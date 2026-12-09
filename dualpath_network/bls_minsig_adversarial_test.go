//go:build integration

package main

import (
	"bytes"
	"math/big"
	"testing"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	blst "github.com/supranational/blst/bindings/go"
)

func TestBLSMinSigRejectsAdversarialPoints(t *testing.T) {
	f := newCommitteeEVM(t)
	h := f.deploy("BLSVectorHarness")
	ikm := bytes.Repeat([]byte{42}, 32)
	message := []byte("DualPath adversarial min-sig vector")
	pk, _ := bls.PublicKey(ikm)
	key, _ := bls.PublicKeyEIP(pk)
	sig, _ := bls.Sign(ikm, message)
	signature, _ := bls.SignatureEIP(sig)
	if !f.call(h, "verify", key, message, signature, false)[0].(bool) {
		t.Fatal("valid control rejected")
	}
	// (0,2) is on y^2=x^3+4, but has order 3, outside the prime-order G1
	// subgroup. Rejecting only off-curve points would miss this input.
	torsion := make([]byte, 128)
	torsion[127] = 2
	offCurve := make([]byte, 128)
	offCurve[127] = 1
	noncanonicalSig := bytes.Clone(signature)
	noncanonicalSig[0] = 1
	noncanonicalKey := bytes.Clone(key)
	noncanonicalKey[64] = 1
	cases := []struct {
		name     string
		key, sig []byte
		pop      bool
	}{
		{"infinity-sig", key, make([]byte, 128), false},
		{"infinity-key", make([]byte, 256), signature, false},
		{"wrong-subgroup", key, torsion, false},
		{"off-curve", key, offCurve, false},
		{"noncanonical-sig", key, noncanonicalSig, false},
		{"noncanonical-key", noncanonicalKey, signature, false},
		{"wrong-domain", key, signature, true},
		{"old-min-pk-key-length", key[:128], signature, false},
		{"old-min-pk-signature-length", key, append(bytes.Clone(signature), signature...), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out []interface{}
			err := h.bound.Call(&bind.CallOpts{}, &out, "verify", tc.key, message, tc.sig, tc.pop)
			if err == nil && out[0].(bool) {
				t.Fatal("adversarial proof accepted")
			}
		})
	}
}

func TestBLSMinSigRogueKeyCannotRegister(t *testing.T) {
	f := newCommitteeEVM(t)
	r := f.deploy("CommitteeRegistry", eth, big.NewInt(3600))
	h := f.deploy("BLSVectorHarness")
	honestIKM := bytes.Repeat([]byte{21}, 32)
	attackerIKM := bytes.Repeat([]byte{22}, 32)
	honestPK, _ := bls.PublicKey(honestIKM)
	attackerPK, _ := bls.PublicKey(attackerIKM)
	honestPoint := new(blst.P2Affine).Uncompress(honestPK)
	attackerPoint := new(blst.P2Affine).Uncompress(attackerPK)
	rogue := new(blst.P2)
	rogue.FromAffine(attackerPoint)
	rogue.SubAssign(honestPoint)
	rogueKey, err := bls.PublicKeyEIP(rogue.ToAffine().Compress())
	if err != nil {
		t.Fatal(err)
	}
	// Demonstrate why PoP is mandatory: honestPK + roguePK = attackerPK.
	// Without enrollment checks, the attacker alone could make a signature
	// appear to include the honest member.
	sum := new(blst.P2Aggregate)
	if !sum.Aggregate([]*blst.P2Affine{honestPoint, rogue.ToAffine()}, true) {
		t.Fatal("reference sum failed")
	}
	sumKey, _ := bls.PublicKeyEIP(sum.ToAffine().Compress())
	message := []byte("rogue key demonstration")
	forged, _ := bls.Sign(attackerIKM, message)
	forgedEIP, _ := bls.SignatureEIP(forged)
	if !f.call(h, "verify", sumKey, message, forgedEIP, false)[0].(bool) {
		t.Fatal("rogue key control invalid")
	}
	// Attacker knows its own scalar, not the rogue key's scalar. Neither an
	// ordinary PoP nor identity binding for its own key admits the rogue key.
	pop, _ := bls.Possession(attackerIKM)
	popEIP, _ := bls.SignatureEIP(pop)
	digest := f.call(r, "registrationDigest", f.address(2), rogueKey)[0].([32]byte)
	binding, _ := bls.Sign(attackerIKM, digest[:])
	bindingEIP, _ := bls.SignatureEIP(binding)
	f.reject(r, 2, eth, "register", rogueKey, popEIP, bindingEIP)
	if len(f.call(r, "publicKeys", f.address(2))[0].([]byte)) != 0 || f.call(r, "stake", f.address(2))[0].(*big.Int).Sign() != 0 {
		t.Fatal("failed rogue enrollment changed registry")
	}
}

func TestBLSNonzeroWordScanIgnoresPadding(t *testing.T) {
	f := newCommitteeEVM(t)
	h := f.deploy("BLSVectorHarness")
	for _, size := range []int{0, 1, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256} {
		zero := make([]byte, size)
		if f.call(h, "nonzeroProbe", zero)[0].(bool) {
			t.Fatalf("padding treated as data at size %d", size)
		}
		for _, i := range []int{0, size / 2, size - 1} {
			if size == 0 {
				continue
			}
			data := bytes.Clone(zero)
			data[i] = 1
			if !f.call(h, "nonzeroProbe", data)[0].(bool) {
				t.Fatalf("nonzero byte %d/%d ignored", i, size)
			}
		}
	}
}
