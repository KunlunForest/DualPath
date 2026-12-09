//go:build integration

package main

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
	blst "github.com/supranational/blst/bindings/go"
)

// Compare the optimized EVM key (including the complement path) with independent
// blst addition of exactly the bitmap's public keys. No Solidity helper is reused.
func checkBLSKeyAgainstBLST(t *testing.T, f *committeeEVM, bitmap *big.Int) {
	t.Helper()
	var points []*blst.P2Affine
	for i := range f.ikms {
		if bitmap.Bit(i) == 0 {
			continue
		}
		pk, err := bls.PublicKey(f.ikms[i])
		if err != nil {
			t.Fatal(err)
		}
		point := new(blst.P2Affine).Uncompress(pk)
		if point == nil {
			t.Fatal("invalid reference key")
		}
		points = append(points, point)
	}
	reference := new(blst.P2Aggregate)
	if !reference.Aggregate(points, true) {
		t.Fatal("reference aggregation failed")
	}
	expected, err := bls.PublicKeyEIP(reference.ToAffine().Compress())
	if err != nil {
		t.Fatal(err)
	}
	got := f.call(f.registry, "signingKey", big.NewInt(1), bitmap)
	if !bytes.Equal(got[0].([]byte), expected) || got[1].(*big.Int).Int64() != int64(len(points)) {
		t.Fatalf("bitmap %x: EVM key/count differs from blst", bitmap)
	}
}

func TestBLSKeyTableAllSubsets(t *testing.T) {
	f := accountableFixture(t, 7, 5)
	for bitmap := int64(1); bitmap < 128; bitmap++ {
		checkBLSKeyAgainstBLST(t, f, big.NewInt(bitmap))
	}
	// The public view must also reject zero, out-of-range bits, and unknown epochs.
	for _, tc := range []struct{ epoch, bitmap *big.Int }{
		{big.NewInt(1), big.NewInt(0)}, {big.NewInt(1), big.NewInt(128)},
		{big.NewInt(999), big.NewInt(1)},
	} {
		var out []interface{}
		if err := f.registry.bound.Call(&bind.CallOpts{}, &out, "signingKey", tc.epoch, tc.bitmap); err == nil {
			t.Fatal("invalid scope accepted by signingKey")
		}
	}
	// Membership reordering in a new epoch must not mutate the old key table.
	members := append([]common.Address(nil), f.members...)
	for i, j := 0, len(members)-1; i < j; i, j = i+1, j-1 {
		members[i], members[j] = members[j], members[i]
	}
	f.tx(f.registry, 0, nil, "createEpoch", members, uint16(5), uint16(2), common.HexToHash("0xabc"))
	checkBLSKeyAgainstBLST(t, f, big.NewInt(63))
}

func TestBLSKeyTableChunkBoundaries(t *testing.T) {
	for _, n := range []int{65, 129, 193, 256} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			q := (n+(n-1)/3)/2 + 1
			// Structural boundary test only: larger configurations exceed Osaka's
			// transaction-gas cap. Use an explicit Prague stress fixture for all
			// table boundaries and bit 255. Gas benchmarks keep the
			// unchanged default fork/limits; this is not a public-deployment claim.
			f := accountableFixture(t, n, q, simulated.WithBlockGasLimit(60_000_000), func(_ *node.Config, c *ethconfig.Config) {
				chain := *c.Genesis.Config
				chain.OsakaTime = nil
				c.Genesis.Config = &chain
				c.RPCGasCap = 60_000_000
			})
			t.Logf("Prague structural fixture: n=%d epochCreate=%d exceedsOsakaTxCap=%t", n, f.epochCreateGas, f.epochCreateGas > params.MaxTxGas)
			all := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(n)), big.NewInt(1))
			cases := []*big.Int{all, new(big.Int).SetBit(new(big.Int), n-1, 1)}
			for _, boundary := range []int{64, 128, 192} {
				if boundary >= n {
					continue
				}
				sparse := new(big.Int).SetBit(new(big.Int), boundary-1, 1)
				sparse.SetBit(sparse, boundary, 1)
				cases = append(cases, sparse, new(big.Int).Xor(all, sparse))
			}
			for _, bitmap := range cases {
				checkBLSKeyAgainstBLST(t, f, bitmap)
			}
		})
	}
}

func TestBLSBitmapCannotRelabelSigners(t *testing.T) {
	f := accountableFixture(t, 7, 5)
	r := f.tx(f.book, 0, eth, "createOrderETH", big.NewInt(31338), common.BytesToHash(f.address(9).Bytes()), f.deadline(), big.NewInt(1))
	id, order := f.orderLocked(r)
	terms := f.termsFor(order, f.address(8), testFillRecord)
	s := f.statement(id, order, 2, terms.Beneficiary, testFillRecord)
	proof := f.proof(s, terms, 1, 0, 1, 2, 3, 4, 5)
	if !f.call(f.verifier, "verifyShares", proof, big.NewInt(6), terms)[0].(bool) {
		t.Fatal("valid BLS proof rejected")
	}
	proof.SignerBitmap = new(big.Int).SetBit(new(big.Int).Set(proof.SignerBitmap), 0, 0)
	proof.SignerBitmap.SetBit(proof.SignerBitmap, 6, 1)
	if f.call(f.verifier, "verifyShares", proof, big.NewInt(6), terms)[0].(bool) {
		t.Fatal("bitmap relabels valid aggregate")
	}
	terms.Beneficiary = f.members[0]
	s.Beneficiary = terms.Beneficiary
	proof = f.proof(s, terms, 1, 0, 1, 2, 3, 4, 5)
	if f.call(f.verifier, "verifyShares", proof, big.NewInt(6), terms)[0].(bool) {
		t.Fatal("beneficiary's signature counted")
	}
	proof = f.proof(s, terms, 1, 1, 2, 3, 4, 5, 6)
	if !f.call(f.verifier, "verifyShares", proof, big.NewInt(6), terms)[0].(bool) {
		t.Fatal("eligible signatures rejected")
	}
}

func TestBLSSingleShareAccountability(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	base, order := f.createOrder()
	s := settlement(base, order)
	ts := f.termsFor(order, f.address(9), testFillRecord)
	refund := refundStatement(base, order)
	tr := f.termsFor(order, order.Terms.User, [32]byte{})
	a := f.proof(s, ts, 1, 2)
	b := f.proof(refund, tr, 1, 2)
	f.tx(f.manager, 0, nil, "submitEquivocationEvidence", a, ts, b, tr)
	for i := 0; i < 4; i++ {
		stake := f.call(f.registry, "stake", f.members[i])[0].(*big.Int)
		if (i == 2 && stake.Sign() != 0) || (i != 2 && stake.Cmp(eth) != 0) {
			t.Fatalf("wrong attribution for signer %d", i)
		}
	}
}
