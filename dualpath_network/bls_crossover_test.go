//go:build integration

package main

import (
	"math/big"
	"testing"
)

// Committee size is not signature count: stateless settlement uses q+1 shares.
func TestBLSSignatureCrossover(t *testing.T) {
	for _, cfg := range []struct{ n, q int }{{34, 23}, {37, 25}, {40, 27}, {43, 29}} {
		for _, scheme := range []uint8{0, 1} {
			result := accountableLifecycle(t, scheme, cfg.n, cfg.q, cfg.n+1, cfg.n+2)
			t.Logf("signers=%d %s", cfg.q+1, result.String())
		}
	}
}

func TestBLSCryptographyGasBreakdown(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	base, order := f.createOrder()
	s := settlement(base, order)
	terms := f.termsFor(order, f.address(9), testFillRecord)
	proof := f.proof(s, terms, 1, 0, 1, 2, 3)
	digest := f.call(f.verifier, "certificateDigest", s, terms)[0].([32]byte)
	key := f.call(f.registry, "signingKey", s.Epoch, proof.SignerBitmap)[0].([]byte)
	harness := f.deploy("BLSVectorHarness")
	measured := f.call(harness, "verifyMeasured", key, digest[:], proof.Signature)
	if !measured[1].(bool) {
		t.Fatal("BLS signature rejected")
	}
	t.Logf("BLS cryptography only (gasleft delta; excludes tx/calldata/registry/settlement) = %s", measured[0].(*big.Int))
	r := f.tx(harness, 0, nil, "verify", key, digest[:], proof.Signature, false)
	t.Logf("BLS cryptography transaction (caller-supplied key, NOT a safe committee verifier) = %d", r.GasUsed)
	if !f.call(f.verifier, "verifyShares", proof, big.NewInt(4), terms)[0].(bool) {
		t.Fatal("committee proof rejected")
	}
	r = f.tx(f.verifier, 0, nil, "verifyShares", proof, big.NewInt(4), terms)
	t.Logf("committee verifyShares transaction (trusted bitmap-derived key; no payout) = %d", r.GasUsed)
}
