// Package bls uses the audited blst primitives and standard min-sig PoP domains.
// It converts standard encodings to EIP-2537 ABI encodings at the EVM boundary.
package bls

import (
	"bytes"
	"errors"

	blst "github.com/supranational/blst/bindings/go"
)

var SignatureDST = []byte("BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_")
var PossessionDST = []byte("BLS_POP_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_")

func key(ikm []byte) (*blst.SecretKey, error) {
	if len(ikm) < 32 {
		return nil, errors.New("BLS IKM must contain at least 32 bytes")
	}
	s := blst.KeyGen(ikm)
	if s == nil {
		return nil, errors.New("BLS key generation failed")
	}
	return s, nil
}
func PublicKey(ikm []byte) ([]byte, error) {
	s, e := key(ikm)
	if e != nil {
		return nil, e
	}
	defer s.Zeroize()
	return new(blst.P2Affine).From(s).Compress(), nil
}
func Sign(ikm, message []byte) ([]byte, error) { return sign(ikm, message, SignatureDST) }
func sign(ikm, message, dst []byte) ([]byte, error) {
	s, e := key(ikm)
	if e != nil {
		return nil, e
	}
	defer s.Zeroize()
	sig := new(blst.P1Affine).Sign(s, message, dst)
	if sig == nil {
		return nil, errors.New("BLS signing failed")
	}
	return sig.Compress(), nil
}
func Possession(ikm []byte) ([]byte, error) {
	pk, e := PublicKey(ikm)
	if e != nil {
		return nil, e
	}
	return sign(ikm, pk, PossessionDST)
}
func Verify(pk, message, signature []byte) bool { return verify(pk, message, signature, SignatureDST) }
func VerifyPossession(pk, proof []byte) bool    { return verify(pk, pk, proof, PossessionDST) }
func verify(pk, message, signature, dst []byte) bool {
	p := new(blst.P2Affine).Uncompress(pk)
	s := new(blst.P1Affine).Uncompress(signature)
	return p != nil && s != nil && s.Verify(true, p, true, message, dst)
}
func Aggregate(signatures [][]byte) ([]byte, error) {
	if len(signatures) == 0 {
		return nil, errors.New("empty aggregation")
	}
	points := make([]*blst.P1Affine, len(signatures))
	for i, raw := range signatures {
		points[i] = new(blst.P1Affine).Uncompress(raw)
		if points[i] == nil || !points[i].SigValidate(true) {
			return nil, errors.New("invalid signature point")
		}
	}
	a := new(blst.P1Aggregate)
	if !a.Aggregate(points, true) {
		return nil, errors.New("aggregate failed")
	}
	return a.ToAffine().Compress(), nil
}
func SignatureEIP(signature []byte) ([]byte, error) {
	p := new(blst.P1Affine).Uncompress(signature)
	if p == nil || !p.SigValidate(true) {
		return nil, errors.New("invalid signature")
	}
	raw := p.Serialize()
	out := make([]byte, 128)
	copy(out[16:64], raw[:48])
	copy(out[80:], raw[48:])
	return out, nil
}
func SignatureFromEIP(raw []byte) ([]byte, error) {
	if len(raw) != 128 || !bytes.Equal(raw[:16], make([]byte, 16)) || !bytes.Equal(raw[64:80], make([]byte, 16)) {
		return nil, errors.New("invalid EIP signature encoding")
	}
	serialized := append(append([]byte{}, raw[16:64]...), raw[80:]...)
	p := new(blst.P1Affine).Deserialize(serialized)
	if p == nil || !p.SigValidate(true) {
		return nil, errors.New("invalid EIP signature point")
	}
	return p.Compress(), nil
}
func PublicKeyEIP(pk []byte) ([]byte, error) {
	p := new(blst.P2Affine).Uncompress(pk)
	if p == nil || !p.KeyValidate() {
		return nil, errors.New("invalid public key")
	}
	raw := p.Serialize()
	out := make([]byte, 256)
	// blst uses c1||c0 for each Fp2 coordinate; EIP-2537 requires c0||c1.
	for i, j := range []int{1, 0, 3, 2} {
		copy(out[i*64+16:(i+1)*64], raw[j*48:(j+1)*48])
	}
	return out, nil
}
func PublicKeyFromEIP(raw []byte) ([]byte, error) {
	if len(raw) != 256 {
		return nil, errors.New("invalid EIP public key length")
	}
	serialized := make([]byte, 192)
	for i, j := range []int{1, 0, 3, 2} {
		if !bytes.Equal(raw[i*64:i*64+16], make([]byte, 16)) {
			return nil, errors.New("noncanonical EIP field")
		}
		copy(serialized[j*48:(j+1)*48], raw[i*64+16:(i+1)*64])
	}
	p := new(blst.P2Affine).Deserialize(serialized)
	if p == nil || !p.KeyValidate() {
		return nil, errors.New("invalid EIP public key point")
	}
	return p.Compress(), nil
}
