package bls

import (
	"bytes"
	"testing"
)

func TestBLSRoundTripAndPoP(t *testing.T) {
	ikm := bytes.Repeat([]byte{42}, 32)
	pk, e := PublicKey(ikm)
	if e != nil {
		t.Fatal(e)
	}
	pop, e := Possession(ikm)
	if e != nil || !VerifyPossession(pk, pop) {
		t.Fatal("PoP failed", e)
	}
	sig, e := Sign(ikm, []byte("settlement"))
	if e != nil || !Verify(pk, []byte("settlement"), sig) {
		t.Fatal("signature failed", e)
	}
	if Verify(pk, []byte("refund"), sig) || Verify(pk, pk, pop) {
		t.Fatal("message/domain replay accepted")
	}
	p, e := PublicKeyEIP(pk)
	if e != nil {
		t.Fatal(e)
	}
	round, e := PublicKeyFromEIP(p)
	if e != nil || !bytes.Equal(round, pk) {
		t.Fatal("public key conversion failed", e)
	}
	s, e := SignatureEIP(sig)
	if e != nil {
		t.Fatal(e)
	}
	round, e = SignatureFromEIP(s)
	if e != nil || !bytes.Equal(round, sig) {
		t.Fatal("signature conversion failed", e)
	}
}
func TestRejectMalformedBLSPoints(t *testing.T) {
	for _, raw := range [][]byte{nil, make([]byte, 96), bytes.Repeat([]byte{255}, 96)} {
		if _, e := PublicKeyEIP(raw); e == nil {
			t.Fatal("bad public key accepted")
		}
	}
	if _, e := SignatureFromEIP(make([]byte, 128)); e == nil {
		t.Fatal("infinity accepted")
	}
	if _, e := Aggregate(nil); e == nil {
		t.Fatal("empty aggregation accepted")
	}
	if _, e := Sign([]byte{1}, nil); e == nil {
		t.Fatal("short seed accepted")
	}
}
