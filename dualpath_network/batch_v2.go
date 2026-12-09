package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const maxSettlementBatch = 16
const maxBatchWaitBlocks uint64 = 3

// Batching changes only the reimbursement schedule. It cannot relax finality.
// nil means the BLS default: at most 3 source blocks, at most 8 orders.
type SettlementBatchConfig struct {
	Disabled      bool   `json:"disabled,omitempty"`
	MaxOrders     int    `json:"maxOrders,omitempty"`
	MaxWaitBlocks uint64 `json:"maxWaitBlocks,omitempty"`
}

func (cfg DualPathNodeConfig) batchOptions() (SettlementBatchConfig, error) {
	out := SettlementBatchConfig{MaxOrders: 8, MaxWaitBlocks: maxBatchWaitBlocks}
	if cfg.SettlementBatch != nil {
		out.Disabled = cfg.SettlementBatch.Disabled
		if cfg.SettlementBatch.MaxOrders != 0 {
			out.MaxOrders = cfg.SettlementBatch.MaxOrders
		}
		if cfg.SettlementBatch.MaxWaitBlocks != 0 {
			out.MaxWaitBlocks = cfg.SettlementBatch.MaxWaitBlocks
		}
	}
	if out.MaxOrders < 2 || out.MaxOrders > maxSettlementBatch || out.MaxWaitBlocks > maxBatchWaitBlocks {
		return out, errors.New("settlementBatch requires 2..16 orders and 1..3 source blocks")
	}
	if cfg.Committee == nil || cfg.Committee.Scheme != "bls" {
		out.Disabled = true
	}
	return out, nil
}

type BatchHeader struct {
	Epoch       *big.Int       `json:"epoch"`
	Root        [32]byte       `json:"root"`
	Beneficiary common.Address `json:"beneficiary"`
	Count       *big.Int       `json:"count"`
}
type BatchProof struct {
	Header       BatchHeader `json:"header"`
	SignerBitmap *big.Int    `json:"signerBitmap"`
	Signature    []byte      `json:"signature"`
}
type BatchEvidence struct {
	Proof     BatchProof
	Statement CertificateStatement
	Index     *big.Int
	Siblings  [][32]byte
}
type BatchProposal struct {
	Header     BatchHeader            `json:"header"`
	Statements []CertificateStatement `json:"statements"`
}
type BatchShare struct {
	Header    BatchHeader `json:"header"`
	Index     uint64      `json:"index"`
	Signature string      `json:"signature"`
}

func (h BatchHeader) validate() error {
	if h.Epoch == nil || !h.Epoch.IsUint64() || h.Epoch.Sign() == 0 || h.Count == nil || !h.Count.IsUint64() ||
		h.Count.Sign() == 0 || h.Count.Uint64() > maxSettlementBatch || h.Root == ([32]byte{}) || h.Beneficiary == (common.Address{}) {
		return errors.New("invalid batch header")
	}
	return nil
}
func sameBatch(a, b BatchHeader) bool {
	return a.validate() == nil && b.validate() == nil && a.Epoch.Cmp(b.Epoch) == 0 && a.Root == b.Root &&
		a.Beneficiary == b.Beneficiary && a.Count.Cmp(b.Count) == 0
}
func batchLeaf(digest common.Hash) [32]byte { return crypto.Keccak256Hash([]byte{0}, digest[:]) }
func batchParent(a, b [32]byte) [32]byte    { return crypto.Keccak256Hash([]byte{1}, a[:], b[:]) }
func batchRoot(leaves [][32]byte) ([32]byte, error) {
	if len(leaves) == 0 || len(leaves) > maxSettlementBatch {
		return [32]byte{}, errors.New("invalid batch size")
	}
	nodes := append([][32]byte(nil), leaves...)
	for len(nodes) > 1 {
		next := make([][32]byte, (len(nodes)+1)/2)
		for i := 0; i < len(nodes); i += 2 {
			j := i + 1
			if j == len(nodes) {
				j = i
			}
			next[i/2] = batchParent(nodes[i], nodes[j])
		}
		nodes = next
	}
	return nodes[0], nil
}
func batchPath(leaves [][32]byte, index int) ([][32]byte, error) {
	if len(leaves) == 0 || len(leaves) > maxSettlementBatch || index < 0 || index >= len(leaves) {
		return nil, errors.New("invalid leaf index")
	}
	nodes := append([][32]byte(nil), leaves...)
	siblings := make([][32]byte, 0)
	for len(nodes) > 1 {
		j := index ^ 1
		if j >= len(nodes) {
			j = index
		}
		siblings = append(siblings, nodes[j])
		next := make([][32]byte, (len(nodes)+1)/2)
		for i := 0; i < len(nodes); i += 2 {
			j := i + 1
			if j == len(nodes) {
				j = i
			}
			next[i/2] = batchParent(nodes[i], nodes[j])
		}
		nodes, index = next, index/2
	}
	return siblings, nil
}

func (c *committeeClient) batchDigest(ctx context.Context, h BatchHeader) (common.Hash, error) {
	if e := h.validate(); e != nil {
		return common.Hash{}, e
	}
	out, e := c.call(ctx, false, "batchDigest", h)
	if e != nil {
		return common.Hash{}, e
	}
	return common.Hash(out[0].([32]byte)), nil
}

func (ve *ValidatorEngine) batchTerms(ctx context.Context, proposal BatchProposal, checkFinality bool) ([]OrderTerms, [][32]byte, error) {
	h := proposal.Header
	if e := h.validate(); e != nil {
		return nil, nil, e
	}
	if len(proposal.Statements) != int(h.Count.Uint64()) {
		return nil, nil, errors.New("batch count mismatch")
	}
	terms := make([]OrderTerms, len(proposal.Statements))
	leaves := make([][32]byte, len(terms))
	for i, s := range proposal.Statements {
		if e := s.validate(); e != nil {
			return nil, nil, e
		}
		if s.Kind != 2 || s.Epoch.Cmp(h.Epoch) != 0 || s.Beneficiary != h.Beneficiary ||
			(i > 0 && bytes.Compare(proposal.Statements[i-1].OrderId[:], s.OrderId[:]) >= 0) {
			return nil, nil, errors.New("mixed batch scope or unsorted/duplicate orders")
		}
		t, epoch, e := ve.termsFor(s.OrderId)
		if e != nil {
			return nil, nil, e
		}
		if epoch != s.Epoch.Uint64() || s.Amount.Cmp(t.Amount) != 0 || s.Recipient != t.Recipient || s.Chain.Cmp(t.Chain) != 0 {
			return nil, nil, errors.New("batch leaf does not match indexed order")
		}
		t.Beneficiary, t.FillRecordHash = s.Beneficiary, s.FillRecordHash
		commitment, e := ve.committee.commitment(ctx, s.OrderId, t)
		if e != nil {
			return nil, nil, e
		}
		if commitment != s.OrderCommitment {
			return nil, nil, errors.New("batch commitment mismatch")
		}
		if checkFinality {
			if e = ve.validateStatement(s); e != nil {
				return nil, nil, e
			}
		}
		digest, e := ve.committee.digest(ctx, s, t)
		if e != nil {
			return nil, nil, e
		}
		terms[i], leaves[i] = t, batchLeaf(digest)
	}
	root, e := batchRoot(leaves)
	if e != nil {
		return nil, nil, e
	}
	if root != h.Root {
		return nil, nil, errors.New("batch root mismatch")
	}
	return terms, leaves, nil
}

func decisionScope(verifier string, s CertificateStatement) string {
	slot := 2
	if s.Kind == 1 {
		slot = 1
	}
	return fmt.Sprintf("%s:%d:%s:%d", verifier, s.Epoch.Uint64(), common.Hash(s.OrderId).Hex(), slot)
}

func (ve *ValidatorEngine) signBatch(ctx context.Context, proposal BatchProposal) (BatchShare, error) {
	var out BatchShare
	if ve.committee == nil || ve.committee.scheme != 1 {
		return out, errors.New("BLS batch signing unavailable")
	}
	if _, _, e := ve.batchTerms(ctx, proposal, true); e != nil {
		return out, e
	}
	h := proposal.Header
	if h.Beneficiary == ve.fromAddr {
		return out, errors.New("beneficiary cannot sign own batch")
	}
	member, e := ve.committee.call(ctx, true, "indexPlusOne", h.Epoch, ve.fromAddr)
	if e != nil {
		return out, e
	}
	index := member[0].(*big.Int)
	if index.Sign() == 0 || len(ve.committee.ikm) == 0 {
		return out, errors.New("not a signing committee member")
	}
	digest, e := ve.committee.batchDigest(ctx, h)
	if e != nil {
		return out, e
	}
	decisions := make(map[string]string, len(proposal.Statements))
	for _, s := range proposal.Statements {
		decisions[decisionScope(ve.cfg.Contracts.Verifier, s)] = s.outcome().Hex()
	}
	// ALL leaves are committed atomically before using the private key. Single
	// and batch signatures intentionally use the very same per-order slots.
	if e = ve.store.ReserveDecisions(decisions); e != nil {
		return out, e
	}
	signature, e := bls.Sign(ve.committee.ikm, digest[:])
	if e != nil {
		return out, e
	}
	out = BatchShare{Header: h, Index: index.Uint64() - 1, Signature: "0x" + hex.EncodeToString(signature)}
	if e = ve.store.saveBatchProposal(digest, proposal); e != nil {
		return out, e
	}
	if e = ve.store.saveBatchShare(digest, ve.fromAddr, out); e != nil {
		return out, e
	}
	return out, nil
}

func (c *committeeClient) authenticateBatch(ctx context.Context, share BatchShare) (common.Hash, common.Address, error) {
	var zero common.Address
	if c.scheme != 1 || share.Index >= 256 {
		return common.Hash{}, zero, errors.New("invalid batch scheme/index")
	}
	if e := share.Header.validate(); e != nil {
		return common.Hash{}, zero, e
	}
	epoch, e := c.call(ctx, true, "epoch", share.Header.Epoch)
	if e != nil {
		return common.Hash{}, zero, e
	}
	if common.Hash(epoch[3].([32]byte)) != c.policy {
		return common.Hash{}, zero, errors.New("batch policy mismatch")
	}
	member, e := c.call(ctx, true, "member", share.Header.Epoch, new(big.Int).SetUint64(share.Index))
	if e != nil {
		return common.Hash{}, zero, e
	}
	who := member[0].(common.Address)
	if who == share.Header.Beneficiary {
		return common.Hash{}, who, errors.New("beneficiary signed own batch")
	}
	digest, e := c.batchDigest(ctx, share.Header)
	if e != nil {
		return digest, who, e
	}
	key, e := bls.PublicKeyFromEIP(member[1].([]byte))
	if e != nil {
		return digest, who, e
	}
	sig, e := hex.DecodeString(strings.TrimPrefix(share.Signature, "0x"))
	if e != nil || !bls.Verify(key, digest[:], sig) {
		return digest, who, errors.New("invalid batch share")
	}
	return digest, who, nil
}

func aggregateBatch(shares []BatchShare) (BatchProof, error) {
	var p BatchProof
	if len(shares) == 0 {
		return p, errors.New("empty batch shares")
	}
	shares = append([]BatchShare(nil), shares...)
	sort.Slice(shares, func(i, j int) bool { return shares[i].Index < shares[j].Index })
	p = BatchProof{Header: shares[0].Header, SignerBitmap: new(big.Int)}
	var sigs [][]byte
	for _, s := range shares {
		if !sameBatch(p.Header, s.Header) || s.Index >= 256 || p.SignerBitmap.Bit(int(s.Index)) != 0 {
			return p, errors.New("mixed root or duplicate batch signer")
		}
		raw, e := hex.DecodeString(strings.TrimPrefix(s.Signature, "0x"))
		if e != nil {
			return p, e
		}
		p.SignerBitmap.SetBit(p.SignerBitmap, int(s.Index), 1)
		sigs = append(sigs, raw)
	}
	sig, e := bls.Aggregate(sigs)
	if e != nil {
		return p, e
	}
	p.Signature, e = bls.SignatureEIP(sig)
	return p, e
}

func (c *committeeClient) decodeProof(raw []byte) (CommitteeProof, error) {
	var out CommitteeProof
	if len(raw) > 32<<10 {
		return out, errors.New("proof too large")
	}
	args := c.va.Methods["verifyShares"].Inputs[:1]
	values, e := args.Unpack(raw)
	if e != nil || len(values) != 1 {
		return out, errors.New("invalid certificate ABI")
	}
	out = *abi.ConvertType(values[0], new(CommitteeProof)).(*CommitteeProof)
	if e = out.Statement.validate(); e != nil {
		return out, e
	}
	if out.SignerBitmap == nil || out.SignerBitmap.Sign() <= 0 || out.SignerBitmap.BitLen() > 256 {
		return out, errors.New("invalid certificate bitmap")
	}
	return out, nil
}

func (s *Store) saveBatchProposal(digest common.Hash, p BatchProposal) error {
	raw, e := json.Marshal(p)
	if e != nil {
		return e
	}
	_, e = s.db.Exec(`INSERT OR IGNORE INTO batch_proposals(digest,proposal,beneficiary) VALUES(?,?,?)`, digest.Hex(), string(raw), strings.ToLower(p.Header.Beneficiary.Hex()))
	return e
}
func (s *Store) saveBatchShare(digest common.Hash, who common.Address, share BatchShare) error {
	raw, e := json.Marshal(share)
	if e != nil {
		return e
	}
	_, e = s.db.Exec(`INSERT OR IGNORE INTO batch_shares(digest,signer,share) VALUES(?,?,?)`, digest.Hex(), strings.ToLower(who.Hex()), string(raw))
	return e
}
func (s *Store) batchShares(digest common.Hash) ([]BatchShare, error) {
	rows, e := s.db.Query(`SELECT share FROM batch_shares WHERE digest=? ORDER BY signer`, digest.Hex())
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []BatchShare
	for rows.Next() {
		var raw string
		if e = rows.Scan(&raw); e != nil {
			return nil, e
		}
		var share BatchShare
		if e = json.Unmarshal([]byte(raw), &share); e != nil {
			return nil, e
		}
		out = append(out, share)
	}
	return out, rows.Err()
}
