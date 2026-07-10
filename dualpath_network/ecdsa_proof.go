// ECDSA-based settlement proof generation for on-chain verification.
//
// This file replaces the BLS threshold signature approach (bls.go) with
// Ethereum-native ECDSA signatures. The generated proofs are verified
// on-chain by the ThresholdSigVerifier contract using ecrecover.
//
// Proof format (matching ThresholdSigVerifier.sol):
//   - Message: keccak256("\x19Ethereum Signed Message:\n32" || keccak256(orderId || solver || fillTxHash))
//     where || denotes abi.encodePacked (tight packing):
//       - orderId:   bytes32 (32 bytes)
//       - solver:    address (20 bytes, NOT padded)
//       - fillTxHash: bytes32 (32 bytes)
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
// Settlement Message Construction
// =============================================================================

// ComputeSettlementMessageHash constructs the EIP-191 personal_sign message hash
// that validators sign to authorize a settlement.
//
// Matches ThresholdSigVerifier.sol:
//
//	bytes32 messageHash = keccak256(
//	    abi.encodePacked("\x19Ethereum Signed Message:\n32",
//	        keccak256(abi.encodePacked(orderId, solver, fillTx))
//	    )
//	);
//
// Where abi.encodePacked concatenates without padding:
//
//	orderId (bytes32, 32 bytes) || solver (address, 20 bytes) || fillTxHash (bytes32, 32 bytes)
func ComputeSettlementMessageHash(orderID, solver, fillTxHash string) common.Hash {
	// Step 1: innerHash = keccak256(abi.encodePacked(orderId, solver, fillTxHash))
	orderIDBytes := common.HexToHash(orderID).Bytes()      // 32 bytes
	solverAddr := common.HexToAddress(solver).Bytes()       // 20 bytes
	fillTxBytes := common.HexToHash(fillTxHash).Bytes()     // 32 bytes

	packed := make([]byte, 0, 32+20+32)
	packed = append(packed, orderIDBytes...)
	packed = append(packed, solverAddr...)
	packed = append(packed, fillTxBytes...)
	innerHash := crypto.Keccak256Hash(packed)

	// Step 2: EIP-191 prefix + innerHash
	prefix := []byte("\x19Ethereum Signed Message:\n32")
	data := make([]byte, 0, len(prefix)+32)
	data = append(data, prefix...)
	data = append(data, innerHash.Bytes()...)

	return crypto.Keccak256Hash(data)
}

// =============================================================================
// Signing
// =============================================================================

// SignSettlementMessage produces a 65-byte ECDSA signature over the settlement
// message (EIP-191 personal_sign format).
//
// Returns the signature as a 65-byte slice: r[0:32] || s[32:64] || v[64].
// The v value is in {27, 28} as expected by ThresholdSigVerifier's ecrecover.
func SignSettlementMessage(privateKey *ecdsa.PrivateKey, orderID, solver, fillTxHash string) ([]byte, error) {
	msgHash := ComputeSettlementMessageHash(orderID, solver, fillTxHash)

	// crypto.Sign returns v ∈ {0, 1} in go-ethereum v1.17+.
	// We add 27 to match EIP-191 format expected by Solidity's ecrecover.
	sig, err := crypto.Sign(msgHash.Bytes(), privateKey)
	if err != nil {
		return nil, fmt.Errorf("ecdsa sign: %w", err)
	}

	// Normalize v to {27, 28} for EIP-191 / ecrecover compatibility
	if sig[64] < 27 {
		sig[64] += 27
	}

	return sig, nil
}

// SignSettlementMessageHex is like SignSettlementMessage but returns a 0x-prefixed hex string.
func SignSettlementMessageHex(privateKey *ecdsa.PrivateKey, orderID, solver, fillTxHash string) (string, error) {
	sig, err := SignSettlementMessage(privateKey, orderID, solver, fillTxHash)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(sig), nil
}

// =============================================================================
// Signature Recovery
// =============================================================================

// RecoverSigner recovers the Ethereum address that produced the given ECDSA signature
// over the settlement message hash.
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
