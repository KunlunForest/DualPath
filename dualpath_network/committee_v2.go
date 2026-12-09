package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"sort"
	"strings"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

//go:embed abi/AccountableVerifier.abi
var accountableVerifierABI []byte

//go:embed abi/CommitteeRegistry.abi
var committeeRegistryABI []byte

type CommitteeConfig struct {
	Scheme    string `json:"scheme"`              // bls or ecdsa; the same fixed epoch and policy
	BLSKeyEnv string `json:"blsKeyEnv,omitempty"` // hex IKM, at least 32 random bytes
}

// CertificateStatement mirrors CertificateV2.Statement field for field.
//
// 2026-11-23 stateless revision: `amount` / `recipient` / `chain` are carried by the
// statement itself (audit D8), so the certified terms are readable straight off the
// certificate instead of only being implied by the commitment hash.
type CertificateStatement struct {
	Epoch                *big.Int       `json:"epoch"`
	Kind                 uint8          `json:"kind"`
	OrderId              [32]byte       `json:"orderId"`
	OrderCommitment      [32]byte       `json:"orderCommitment"`
	Beneficiary          common.Address `json:"beneficiary"`
	FillRecordHash       [32]byte       `json:"fillRecordHash"`
	SourceBlock          *big.Int       `json:"sourceBlock"`
	SourceBlockHash      [32]byte       `json:"sourceBlockHash"`
	SourceTxHash         [32]byte       `json:"sourceTxHash"`
	SourceLogIndex       *big.Int       `json:"sourceLogIndex"`
	DestinationBlock     *big.Int       `json:"destinationBlock"`
	DestinationBlockHash [32]byte       `json:"destinationBlockHash"`
	DestinationTxHash    [32]byte       `json:"destinationTxHash"`
	DestinationLogIndex  *big.Int       `json:"destinationLogIndex"`
	DestinationTimestamp *big.Int       `json:"destinationTimestamp"`
	Amount               *big.Int       `json:"amount"`
	Recipient            [32]byte       `json:"recipient"`
	Chain                *big.Int       `json:"chain"`
}

type CommitteeProof struct {
	Statement    CertificateStatement
	Scheme       uint8
	SignerBitmap *big.Int
	Signature    []byte
}

// CommitteeRoute is one entry of AccountableVerifier.routes: the destination vault
// and destination token that a (source token, destination chain) pair settles into.
type CommitteeRoute struct {
	Vault common.Address
	Token common.Address
}

type CommitteeShare struct {
	Statement CertificateStatement `json:"statement"`
	Scheme    uint8                `json:"scheme"`
	Index     uint64               `json:"index"`
	Signature string               `json:"signature"`
	Endpoint  string               `json:"endpoint,omitempty"`
}

type committeeClient struct {
	client             *ethclient.Client
	verifier, registry common.Address
	va, ra             abi.ABI
	scheme             uint8
	ikm                []byte
	policy             common.Hash
}

func (c DualPathNodeConfig) FinalityPolicyHash() (common.Hash, error) {
	type policyEntry struct {
		Chain uint64 `json:"chain"`
		Mode  string `json:"mode"`
		Depth uint64 `json:"depth"`
	}
	entries := []policyEntry{}
	seen := map[uint64]bool{}
	for _, chain := range append([]ChainConfig{c.SourceChain}, c.DestinationChains...) {
		p, e := chain.Finality.normalized()
		if e != nil {
			return common.Hash{}, e
		}
		if seen[chain.ChainID] {
			return common.Hash{}, errors.New("duplicate chain ID")
		}
		seen[chain.ChainID] = true
		entries = append(entries, policyEntry{chain.ChainID, p.Mode, p.Confirmations})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Chain < entries[j].Chain })
	raw, e := json.Marshal(struct {
		Version string        `json:"version"`
		Source  uint64        `json:"source"`
		Chains  []policyEntry `json:"chains"`
	}{"DualPathFinalityV2", c.SourceChain.ChainID, entries})
	if e != nil {
		return common.Hash{}, e
	}
	return crypto.Keccak256Hash(raw), nil
}
func newCommitteeClient(ctx context.Context, cfg DualPathNodeConfig, client *ethclient.Client, self common.Address) (*committeeClient, error) {
	va, e := abi.JSON(bytes.NewReader(accountableVerifierABI))
	if e != nil {
		return nil, e
	}
	ra, e := abi.JSON(bytes.NewReader(committeeRegistryABI))
	if e != nil {
		return nil, e
	}
	c := &committeeClient{client: client, verifier: common.HexToAddress(cfg.Contracts.Verifier), va: va, ra: ra}
	switch cfg.Committee.Scheme {
	case "bls":
		c.scheme = 1
	case "ecdsa":
		c.scheme = 0
	default:
		return nil, errors.New("committee scheme must be bls or ecdsa")
	}
	options, e := cfg.batchOptions()
	if e != nil {
		return nil, e
	}
	if !options.Disabled {
		support, err := c.call(ctx, false, "maxBatchSize")
		if err != nil || len(support) != 1 || support[0].(*big.Int).Uint64() != maxSettlementBatch {
			return nil, errors.New("batching requires the batch-capable verifier deployment; disable settlementBatch for a legacy deployment")
		}
	}
	result, e := c.call(ctx, false, "registry")
	if e != nil {
		return nil, e
	}
	c.registry = result[0].(common.Address)
	result, e = c.call(ctx, false, "orderBook")
	if e != nil {
		return nil, e
	}
	if result[0].(common.Address) != common.HexToAddress(cfg.Contracts.OrderBook) {
		return nil, errors.New("committee verifier bound to different OrderBook")
	}
	c.policy, e = cfg.FinalityPolicyHash()
	if e != nil {
		return nil, e
	}
	result, e = c.call(ctx, true, "currentEpoch")
	if e != nil {
		return nil, e
	}
	epoch := result[0].(*big.Int)
	values, e := c.call(ctx, true, "epoch", epoch)
	if e != nil {
		return nil, e
	}
	if common.Hash(values[3].([32]byte)) != c.policy {
		// Old epochs can still have open orders after a policy rotation. Enforce
		// the pinned policy per certificate, rather than disabling their signers.
		slog.Warn("current epoch policy differs; only matching historical epochs can be signed")
	}
	registered, e := c.call(ctx, true, "publicKeys", self)
	if e != nil {
		return nil, e
	}
	// Retired members must also recover their key after restart while old orders
	// remain open. Registry keys are immutable across epochs for each identity.
	if c.scheme == 1 && len(registered[0].([]byte)) != 0 {
		if cfg.Committee.BLSKeyEnv == "" {
			return nil, errors.New("committee member requires blsKeyEnv")
		}
		c.ikm, e = hex.DecodeString(strings.TrimPrefix(os.Getenv(cfg.Committee.BLSKeyEnv), "0x"))
		if e != nil || len(c.ikm) < 32 {
			return nil, errors.New("invalid or missing BLS IKM environment variable")
		}
		pk, e := bls.PublicKey(c.ikm)
		if e != nil {
			return nil, e
		}
		encoded, e := bls.PublicKeyEIP(pk)
		if e != nil {
			return nil, e
		}
		if !bytes.Equal(encoded, registered[0].([]byte)) {
			return nil, errors.New("BLS key does not match registered identity")
		}
	}
	return c, nil
}
func (c *committeeClient) call(ctx context.Context, registry bool, name string, args ...interface{}) ([]interface{}, error) {
	contract, a := c.verifier, c.va
	if registry {
		contract, a = c.registry, c.ra
	}
	data, e := a.Pack(name, args...)
	if e != nil {
		return nil, e
	}
	result, e := c.client.CallContract(ctx, ethereum.CallMsg{To: &contract, Data: data}, nil)
	if e != nil {
		return nil, e
	}
	return a.Unpack(name, result)
}

// commitment asks the contract to recompute the order commitment from the terms we
// are about to submit. Keeping the hash in Solidity means the node can never sign a
// commitment that differs from the one the contract will check.
func (c *committeeClient) commitment(ctx context.Context, id [32]byte, t OrderTerms) ([32]byte, error) {
	out, e := c.call(ctx, false, "commitmentOf", id, t)
	if e != nil {
		return [32]byte{}, e
	}
	value, ok := out[0].([32]byte)
	if !ok {
		return [32]byte{}, fmt.Errorf("commitmentOf: unexpected type %T", out[0])
	}
	return value, nil
}
func (c *committeeClient) route(ctx context.Context, chain *big.Int, token common.Address) (CommitteeRoute, error) {
	out, e := c.call(ctx, false, "routes", chain, token)
	if e != nil {
		return CommitteeRoute{}, e
	}
	return CommitteeRoute{Vault: out[0].(common.Address), Token: out[1].(common.Address)}, nil
}
func (c *committeeClient) digest(ctx context.Context, s CertificateStatement, t OrderTerms) (common.Hash, error) {
	out, e := c.call(ctx, false, "certificateDigest", s, t)
	if e != nil {
		return common.Hash{}, e
	}
	return common.Hash(out[0].([32]byte)), nil
}
func (c *committeeClient) proofBytes(proof CommitteeProof) ([]byte, error) {
	return c.va.Methods["verifyShares"].Inputs[:1].Pack(proof)
}

// newStatement seeds a certificate statement from the terms it certifies. Amount,
// recipient and chain are copied in so the signed payload is self-describing.
func newStatement(epoch *big.Int, id, commitment [32]byte, kind uint8, t OrderTerms) CertificateStatement {
	return CertificateStatement{
		Epoch:                epoch,
		Kind:                 kind,
		OrderId:              id,
		OrderCommitment:      commitment,
		Beneficiary:          t.Beneficiary,
		FillRecordHash:       t.FillRecordHash,
		Amount:               t.Amount,
		Recipient:            t.Recipient,
		Chain:                t.Chain,
		SourceBlock:          new(big.Int),
		SourceLogIndex:       new(big.Int),
		DestinationBlock:     new(big.Int),
		DestinationLogIndex:  new(big.Int),
		DestinationTimestamp: new(big.Int),
	}
}
func (s CertificateStatement) validate() error {
	for _, n := range []*big.Int{s.Epoch, s.SourceBlock, s.SourceLogIndex, s.DestinationBlock, s.DestinationLogIndex, s.DestinationTimestamp, s.Amount, s.Chain} {
		if n == nil || n.Sign() < 0 || n.BitLen() > 64 {
			return errors.New("invalid certificate integer")
		}
	}
	if s.Epoch.Sign() == 0 || s.Kind < 1 || s.Kind > 3 || s.OrderId == ([32]byte{}) || s.Beneficiary == (common.Address{}) {
		return errors.New("invalid certificate scope")
	}
	return nil
}
func (s CertificateStatement) outcome() common.Hash {
	// Same ABI encoding as CertificateV2.outcome; only anchors may change freely.
	return crypto.Keccak256Hash(wordUint256(new(big.Int).SetUint64(uint64(s.Kind))), s.OrderCommitment[:], wordAddress(s.Beneficiary), s.FillRecordHash[:])
}

// authenticate re-verifies a share against locally indexed terms. The epoch and the
// terms come from the OrderLocked event, so a share that replays a different epoch
// or different terms cannot be accepted even if its signature is valid.
func (c *committeeClient) authenticate(ctx context.Context, share CommitteeShare, t OrderTerms, epoch uint64) (common.Hash, common.Address, error) {
	if e := share.Statement.validate(); e != nil {
		return common.Hash{}, common.Address{}, e
	}
	if share.Index >= 256 || share.Scheme != c.scheme {
		return common.Hash{}, common.Address{}, errors.New("invalid signature scheme/index")
	}
	if share.Statement.Epoch.Uint64() != epoch {
		return common.Hash{}, common.Address{}, errors.New("certificate epoch is not the order epoch")
	}
	if share.Statement.Amount.Cmp(t.Amount) != 0 || share.Statement.Recipient != t.Recipient || share.Statement.Chain.Cmp(t.Chain) != 0 {
		return common.Hash{}, common.Address{}, errors.New("certificate terms mismatch")
	}
	commitment, e := c.commitment(ctx, share.Statement.OrderId, t)
	if e != nil {
		return common.Hash{}, common.Address{}, e
	}
	if commitment != share.Statement.OrderCommitment {
		return common.Hash{}, common.Address{}, errors.New("order commitment mismatch")
	}
	epochInfo, e := c.call(ctx, true, "epoch", share.Statement.Epoch)
	if e != nil {
		return common.Hash{}, common.Address{}, e
	}
	if common.Hash(epochInfo[3].([32]byte)) != c.policy {
		return common.Hash{}, common.Address{}, errors.New("policy mismatch")
	}
	members, e := c.call(ctx, true, "member", share.Statement.Epoch, new(big.Int).SetUint64(share.Index))
	if e != nil {
		return common.Hash{}, common.Address{}, e
	}
	who := members[0].(common.Address)
	if share.Statement.Kind != 3 && who == share.Statement.Beneficiary {
		return common.Hash{}, who, errors.New("beneficiary cannot sign own certificate")
	}
	digest, e := c.digest(ctx, share.Statement, t)
	if e != nil {
		return digest, who, e
	}
	signature, e := hex.DecodeString(strings.TrimPrefix(share.Signature, "0x"))
	if e != nil {
		return digest, who, e
	}
	if c.scheme == 1 {
		pk, e := bls.PublicKeyFromEIP(members[1].([]byte))
		if e != nil || !bls.Verify(pk, digest[:], signature) {
			return digest, who, errors.New("invalid BLS share")
		}
	} else {
		recovered, e := RecoverSigner(digest, signature)
		if e != nil || recovered != who {
			return digest, who, errors.New("invalid ECDSA share")
		}
	}
	return digest, who, nil
}
func (c *committeeClient) aggregate(shares []CommitteeShare) (CommitteeProof, error) {
	if len(shares) == 0 {
		return CommitteeProof{}, errors.New("empty certificate")
	}
	sort.Slice(shares, func(i, j int) bool { return shares[i].Index < shares[j].Index })
	proof := CommitteeProof{Statement: shares[0].Statement, Scheme: c.scheme, SignerBitmap: new(big.Int)}
	var signatures [][]byte
	first, _ := json.Marshal(proof.Statement)
	for _, s := range shares {
		encoded, _ := json.Marshal(s.Statement)
		if s.Scheme != c.scheme || !bytes.Equal(first, encoded) || s.Index >= 256 || proof.SignerBitmap.Bit(int(s.Index)) != 0 {
			return proof, errors.New("mixed certificate or duplicate signer")
		}
		proof.SignerBitmap.SetBit(proof.SignerBitmap, int(s.Index), 1)
		sig, e := hex.DecodeString(strings.TrimPrefix(s.Signature, "0x"))
		if e != nil {
			return proof, e
		}
		signatures = append(signatures, sig)
	}
	if c.scheme == 1 {
		sig, e := bls.Aggregate(signatures)
		if e != nil {
			return proof, e
		}
		proof.Signature, e = bls.SignatureEIP(sig)
		return proof, e
	}
	proof.Signature = bytes.Join(signatures, nil)
	return proof, nil
}
func (s *Store) saveShare(digest common.Hash, who common.Address, share CommitteeShare) error {
	raw, e := json.Marshal(share)
	if e != nil {
		return e
	}
	_, e = s.db.Exec(`INSERT OR IGNORE INTO certificate_shares(epoch,kind,order_id,digest,signer,signature,certificate,received_at) VALUES(?,?,?,?,?,?,?,strftime('%s','now'))`, share.Statement.Epoch.Uint64(), share.Statement.Kind, common.Hash(share.Statement.OrderId).Hex(), digest.Hex(), strings.ToLower(who.Hex()), share.Signature, string(raw))
	return e
}
func (s *Store) certificateGroups() (map[string][]CommitteeShare, error) {
	rows, e := s.db.Query(`SELECT digest,certificate FROM certificate_shares ORDER BY received_at`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	groups := map[string][]CommitteeShare{}
	for rows.Next() {
		var digest, raw string
		if e := rows.Scan(&digest, &raw); e != nil {
			return nil, e
		}
		var share CommitteeShare
		if e := json.Unmarshal([]byte(raw), &share); e != nil {
			return nil, e
		}
		groups[digest] = append(groups[digest], share)
	}
	return groups, rows.Err()
}
func (c *committeeClient) description() string {
	return fmt.Sprintf("committee registry %s, scheme %d", c.registry.Hex(), c.scheme)
}
