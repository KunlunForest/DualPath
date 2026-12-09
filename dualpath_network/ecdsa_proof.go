// ECDSA settlement-proof construction for on-chain verification.
//
// 2026-10-27 (P0-1 / P0-2): the settlement certificate is now an EIP-712 typed-data
// digest instead of an EIP-191 personal_sign over abi.encodePacked(...). The old
// preimage
//
//	keccak256(orderId || solver || fillTxHash)
//
// committed only to "some M validators agreed that a fill happened". It did not
// commit to the amount, the recipient or the destination chain, so the terms of
// the transfer were enforced only by the off-chain verifyMatch rule -- an honest
// validator could sign a fill whose terms differed from the order and nothing on
// chain could tell. The typed data binds them:
//
//	domain     = EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
//	             name="DualPath", version="1", chainId=sourceChain.chainId,
//	             verifyingContract=contracts.verifier (ThresholdSigVerifier)
//	Settlement = Settlement(bytes32 orderId,address solver,bytes32 fillTxHash,
//	                        uint256 amount,bytes32 recipient,uint256 destinationChainId)
//	Assignment = Assignment(bytes32 orderId,address solver,uint256 sourceChainId)
//	Claim      = Claim(bytes32 orderId,address solver,uint256 feeDiscountBps)
//	digest     = keccak256(0x1901 || domainSeparator || structHash)
//
// Three separate structTypes replace the previous "one preimage shape, different
// prefix" scheme, so a selection signature can never be replayed as a settlement
// certificate, and a solver claim (which used to smuggle discountBps into the
// fillTxHash slot) is a different statement again.
//
// The verifier also enforces ABSTENTION: the beneficiary (the reimbursed solver)
// never counts towards the quorum of its own order. That rule lives in the
// contract, but it has a consequence for the off-chain engines, which is why
// StoreSettlementSig records the beneficiary and why a certificate assembled with
// M signatures from a set that includes the winner will simply not verify.
//
// Proof format (matching ThresholdSigVerifier.sol):
//   - Each signature: 65 bytes ECDSA (r[32] || s[32] || v[1]), v ∈ {27, 28}
//   - Settlement proof: N × 65 bytes concatenated, sorted by signer address ascending
//
// The ascending-address ordering is critical: ThresholdSigVerifier enforces
// signer > lastSigner to prevent duplicate counting of the same validator.

package main

import (
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// MustMarshalJSON is a helper that never fails on HotStuff types.
func MustMarshalJSON(v interface{}) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("hotstuff: marshal failed: %v", err))
	}
	return b
}

// =============================================================================
// EIP-712 typehashes
// =============================================================================
//
// These strings MUST stay byte-identical to the constants in
// ThresholdSigVerifier.sol. A single character of drift makes every recovered
// signer address random, i.e. every settlement reverts with
// "Invalid settlement proof".

var (
	eip712DomainTypehash = crypto.Keccak256Hash([]byte(
		"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
	settlementTypehash = crypto.Keccak256Hash([]byte(
		"Settlement(bytes32 orderId,address solver,bytes32 fillTxHash,uint256 amount,bytes32 recipient,uint256 destinationChainId)"))
	assignmentTypehash = crypto.Keccak256Hash([]byte(
		"Assignment(bytes32 orderId,address solver,uint256 sourceChainId)"))
	claimTypehash = crypto.Keccak256Hash([]byte(
		"Claim(bytes32 orderId,address solver,uint256 feeDiscountBps)"))

	eip712NameHash    = crypto.Keccak256Hash([]byte("DualPath"))
	eip712VersionHash = crypto.Keccak256Hash([]byte("1"))
)

// =============================================================================
// Message Construction
// =============================================================================

// SettlementTerms is the exact set of facts a settlement certificate commits to.
// Every field must be the source-chain truth (the OrderBook order struct), not a
// value re-derived from the destination-chain fill: the contract recomputes the
// digest from the order, so anything else fails verification.
type SettlementTerms struct {
	OrderID            string   // bytes32 hex
	Solver             string   // reimbursed solver (the abstaining party)
	FillTxHash         string   // destination-chain fill tx hash (bytes32 hex)
	Amount             *big.Int // order.amount (net, equal to the fill amount)
	Recipient          string   // order.recipient (bytes32 hex)
	DestinationChainID uint64   // order.destinationChainId
}

// wordUint256 mirrors abi.encode(uint256 ...) — 32-byte big-endian.
func wordUint256(v *big.Int) []byte {
	if v == nil {
		return make([]byte, 32)
	}
	return common.BigToHash(v).Bytes()
}

// wordAddress mirrors abi.encode(address ...) — 32-byte, left-padded.
func wordAddress(a common.Address) []byte {
	return common.BytesToHash(a.Bytes()).Bytes()
}

// wordBytes32 mirrors abi.encode(bytes32 ...).
func wordBytes32(h string) []byte {
	return common.HexToHash(h).Bytes()
}

// DomainSeparator builds the EIP-712 domain separator for this node's source chain.
func (c DualPathNodeConfig) DomainSeparator() (common.Hash, error) {
	verifierHex := strings.TrimSpace(c.Contracts.Verifier)
	if verifierHex == "" {
		return common.Hash{}, fmt.Errorf("eip712: contracts.verifier is not configured")
	}
	verifier := common.HexToAddress(verifierHex)
	if verifier == (common.Address{}) {
		return common.Hash{}, fmt.Errorf("eip712: contracts.verifier is the zero address (%q)", verifierHex)
	}
	chainID := new(big.Int).SetUint64(c.SourceChain.ChainID)
	return crypto.Keccak256Hash(
		eip712DomainTypehash.Bytes(),
		eip712NameHash.Bytes(),
		eip712VersionHash.Bytes(),
		wordUint256(chainID),
		wordAddress(verifier),
	), nil
}

// typedDataDigest wraps a struct hash into the EIP-712 digest "\x19\x01" ‖ domain ‖ struct.
func typedDataDigest(domain, structHash common.Hash) common.Hash {
	packed := make([]byte, 0, 2+32+32)
	packed = append(packed, 0x19, 0x01)
	packed = append(packed, domain.Bytes()...)
	packed = append(packed, structHash.Bytes()...)
	return crypto.Keccak256Hash(packed)
}

// SettlementDigest computes the digest validators sign for a settlement certificate.
func (c DualPathNodeConfig) SettlementDigest(t SettlementTerms) (common.Hash, error) {
	domain, err := c.DomainSeparator()
	if err != nil {
		return common.Hash{}, err
	}
	if t.Amount == nil {
		return common.Hash{}, fmt.Errorf("eip712: settlement amount is nil (order %s)", t.OrderID)
	}
	structHash := crypto.Keccak256Hash(
		settlementTypehash.Bytes(),
		wordBytes32(t.OrderID),
		wordAddress(common.HexToAddress(t.Solver)),
		wordBytes32(t.FillTxHash),
		wordUint256(t.Amount),
		wordBytes32(t.Recipient),
		wordUint256(new(big.Int).SetUint64(t.DestinationChainID)),
	)
	return typedDataDigest(domain, structHash), nil
}

// AssignmentDigest computes the digest validators sign when they elect a solver.
func (c DualPathNodeConfig) AssignmentDigest(orderID, solver string, sourceChainID uint64) (common.Hash, error) {
	domain, err := c.DomainSeparator()
	if err != nil {
		return common.Hash{}, err
	}
	structHash := crypto.Keccak256Hash(
		assignmentTypehash.Bytes(),
		wordBytes32(orderID),
		wordAddress(common.HexToAddress(solver)),
		wordUint256(new(big.Int).SetUint64(sourceChainID)),
	)
	return typedDataDigest(domain, structHash), nil
}

// ClaimDigest computes the digest a solver signs to bid for an order.
//
// This used to reuse the settlement preimage with discountBps smuggled into the
// fillTxHash slot; it is now a distinct structType so a claim signature can never
// be mistaken for a settlement signature.
func (c DualPathNodeConfig) ClaimDigest(orderID, solver string, discountBps uint64) (common.Hash, error) {
	domain, err := c.DomainSeparator()
	if err != nil {
		return common.Hash{}, err
	}
	structHash := crypto.Keccak256Hash(
		claimTypehash.Bytes(),
		wordBytes32(orderID),
		wordAddress(common.HexToAddress(solver)),
		wordUint256(new(big.Int).SetUint64(discountBps)),
	)
	return typedDataDigest(domain, structHash), nil
}

// =============================================================================
// Signing
// =============================================================================

// signDigest produces a 65-byte signature with v ∈ {27, 28}.
func signDigest(privateKey *ecdsa.PrivateKey, digest common.Hash) ([]byte, error) {
	sig, err := crypto.Sign(digest.Bytes(), privateKey)
	if err != nil {
		return nil, fmt.Errorf("ecdsa sign: %w", err)
	}
	// go-ethereum returns v ∈ {0, 1}; Solidity ecrecover expects {27, 28}.
	if sig[64] < 27 {
		sig[64] += 27
	}
	return sig, nil
}

// SignSettlement produces a 65-byte signature over a settlement certificate.
func (c DualPathNodeConfig) SignSettlement(privateKey *ecdsa.PrivateKey, t SettlementTerms) ([]byte, error) {
	digest, err := c.SettlementDigest(t)
	if err != nil {
		return nil, err
	}
	return signDigest(privateKey, digest)
}

// SignSettlementHex is like SignSettlement but returns a 0x-prefixed hex string.
func (c DualPathNodeConfig) SignSettlementHex(privateKey *ecdsa.PrivateKey, t SettlementTerms) (string, error) {
	sig, err := c.SignSettlement(privateKey, t)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(sig), nil
}

// SignAssignmentHex signs "solver X is elected for orderId on chain sourceChainID".
func (c DualPathNodeConfig) SignAssignmentHex(privateKey *ecdsa.PrivateKey, orderID, solver string, sourceChainID uint64) (string, error) {
	digest, err := c.AssignmentDigest(orderID, solver, sourceChainID)
	if err != nil {
		return "", err
	}
	sig, err := signDigest(privateKey, digest)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(sig), nil
}

// SignClaimHex signs a solver's bid for an order.
func (c DualPathNodeConfig) SignClaimHex(privateKey *ecdsa.PrivateKey, orderID, solver string, discountBps uint64) (string, error) {
	digest, err := c.ClaimDigest(orderID, solver, discountBps)
	if err != nil {
		return "", err
	}
	sig, err := signDigest(privateKey, digest)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(sig), nil
}

// =============================================================================
// Signature Recovery
// =============================================================================

// RecoverSigner recovers the Ethereum address that produced the given ECDSA signature
// over the given digest.
//
// The signature must be 65 bytes: r[0:32] || s[32:64] || v[64] with v ∈ {27, 28}.
func RecoverSigner(messageHash common.Hash, signature []byte) (common.Address, error) {
	if len(signature) != 65 {
		return common.Address{}, fmt.Errorf("invalid signature length: %d, expected 65", len(signature))
	}

	// crypto.SigToPub expects v ∈ {0, 1}, crypto.Sign produces v ∈ {27, 28}
	sig := make([]byte, 65)
	copy(sig, signature)
	if sig[64] >= 27 {
		sig[64] -= 27
	}

	pubKey, err := crypto.SigToPub(messageHash.Bytes(), sig)
	if err != nil {
		return common.Address{}, fmt.Errorf("recover public key: %w", err)
	}

	return crypto.PubkeyToAddress(*pubKey), nil
}

// =============================================================================
// Proof Assembly
// =============================================================================

// BuildSettlementProof constructs the on-chain settlement proof from a set of
// validator ECDSA signatures.
//
// Signatures are sorted by signer address (ascending, case-insensitive) to
// satisfy ThresholdSigVerifier's duplicate-prevention logic:
//
//	if (isValidator[signer] && signer > lastSigner) { ... }
//
// Returns the concatenated 65-byte signatures as a byte slice.
// Total length = len(sigsByAddr) * 65.
func BuildSettlementProof(sigsByAddr map[string]string) ([]byte, error) {
	if len(sigsByAddr) == 0 {
		return nil, fmt.Errorf("no signatures provided")
	}

	// Collect and sort addresses (case-insensitive ascending)
	addrs := make([]string, 0, len(sigsByAddr))
	for addr := range sigsByAddr {
		addrs = append(addrs, addr)
	}
	sort.Slice(addrs, func(i, j int) bool {
		return strings.ToLower(addrs[i]) < strings.ToLower(addrs[j])
	})

	// Concatenate 65-byte signatures in sorted order
	var proof []byte
	for _, addr := range addrs {
		sigHex := strings.TrimPrefix(sigsByAddr[addr], "0x")
		sig, err := hex.DecodeString(sigHex)
		if err != nil {
			return nil, fmt.Errorf("decode signature for %s: %w", addr, err)
		}
		if len(sig) != 65 {
			return nil, fmt.Errorf("signature for %s has wrong length: %d, expected 65", addr, len(sig))
		}
		proof = append(proof, sig...)
	}

	return proof, nil
}

// BuildSettlementProofHex is like BuildSettlementProof but returns a 0x-prefixed hex string.
func BuildSettlementProofHex(sigsByAddr map[string]string) (string, error) {
	proof, err := BuildSettlementProof(sigsByAddr)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(proof), nil
}

// BuildSettlementProofFromCertSigs extracts per-cert signatures from a QC's
// CertSigs map and builds the settlement proof for a specific orderId.
//
// qcCertSigs is qc.CertSigs[orderId] which maps validatorAddr → ECDSA sig hex.
func BuildSettlementProofFromCertSigs(qcCertSigs map[string]string) (string, error) {
	return BuildSettlementProofHex(qcCertSigs)
}

// =============================================================================
// Proposal / Vote Hashing
// =============================================================================

// ComputeProposalHash produces a unique hash of a proposal for voting purposes.
// This hash is what validators sign with their vote ECDSA signatures.
//
// Uses keccak256 over all proposal fields that affect consensus.
func ComputeProposalHash(p *Proposal) string {
	// Hash the canonical JSON representation of consensus-relevant fields
	data := MustMarshalJSON(struct {
		ViewNumber   uint64           `json:"viewNumber"`
		Proposer     uint64           `json:"proposer"`
		ParentQCHash string           `json:"parentQC"`
		Height       uint64           `json:"height"`
		TimestampMs  int64            `json:"timestampMs"`
		Certificates []SettlementCert `json:"certificates"`
	}{
		ViewNumber:   p.ViewNumber,
		Proposer:     p.Proposer,
		ParentQCHash: p.ParentQCHash,
		Height:       p.Height,
		TimestampMs:  p.TimestampMs,
		Certificates: p.Certificates,
	})
	return "0x" + hex.EncodeToString(crypto.Keccak256(data))
}

// ComputeVoteHash produces the hash that a validator's ECDSA vote signature covers.
//
//	keccak256(abi.encodePacked(voteType, viewNumber, proposalHash))
func ComputeVoteHash(voteType VoteType, viewNumber uint64, proposalHash string) common.Hash {
	vt := byte(voteType)
	proposalHashBytes := common.HexToHash(proposalHash).Bytes()

	// Encode viewNumber as uint256 (32 bytes, big-endian)
	var viewBytes [32]byte
	viewBytes[24] = byte(viewNumber >> 56)
	viewBytes[25] = byte(viewNumber >> 48)
	viewBytes[26] = byte(viewNumber >> 40)
	viewBytes[27] = byte(viewNumber >> 32)
	viewBytes[28] = byte(viewNumber >> 24)
	viewBytes[29] = byte(viewNumber >> 16)
	viewBytes[30] = byte(viewNumber >> 8)
	viewBytes[31] = byte(viewNumber)

	packed := make([]byte, 0, 1+32+32)
	packed = append(packed, vt)
	packed = append(packed, viewBytes[:]...)
	packed = append(packed, proposalHashBytes...)

	return crypto.Keccak256Hash(packed)
}

// computeReputationMsgHash builds the EIP-191 message hash for reputation signing.
func computeReputationMsgHash(participants []string, deltas []string, nonce uint64, chainID uint64) []byte {
	data := fmt.Sprintf("%v|%v|%d|%d", participants, deltas, nonce, chainID)
	inner := crypto.Keccak256Hash([]byte(data))
	prefixed := fmt.Sprintf("\x19Ethereum Signed Message:\n32%s", string(inner[:]))
	return crypto.Keccak256([]byte(prefixed))
}

// SignGenericMessageHex signs a pre-computed message hash with ECDSA.
func SignGenericMessageHex(privateKey *ecdsa.PrivateKey, msgHash []byte) (string, error) {
	sig, err := crypto.Sign(msgHash, privateKey)
	if err != nil {
		return "", err
	}
	if sig[64] < 27 {
		sig[64] += 27
	}
	return "0x" + hex.EncodeToString(sig), nil
}
