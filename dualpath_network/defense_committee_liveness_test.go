//go:build integration

package main

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// This is a boundary regression, not a protocol change. Registry acceptance of a
// base quorum does not imply settlement liveness under q+1 and abstention.
func TestDefenseSettlementLivenessBoundary(t *testing.T) {
	t.Run("external_beneficiary_tolerates_one_withholder", func(t *testing.T) {
		f := accountableFixtureWithFault(t, 6, 4, 1)
		base, o := f.createOrder()
		s := settlement(base, o)
		terms := f.termsFor(o, s.Beneficiary, testFillRecord)
		if f.call(f.registry, "indexPlusOne", f.epoch, s.Beneficiary)[0].(*big.Int).Sign() != 0 {
			t.Fatal("fixture beneficiary must be outside the committee")
		}
		// Member 5 withholds; the other five clear q+1.
		proof := f.proof(s, terms, 1, 0, 1, 2, 3, 4)
		f.tx(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(proof))
		if !f.call(f.book, "isSpent", s.OrderId)[0].(bool) {
			t.Fatal("settlement did not close the order")
		}
		t.Log("n=6 q=4 f=1 external beneficiary: five remaining signatures settle")
	})
	t.Run("member_beneficiary_can_stall_with_one_other_withholder", func(t *testing.T) {
		f := accountableFixtureWithFault(t, 6, 4, 1)
		base, o := f.createOrder()
		s := settlement(base, o)
		s.Beneficiary = f.members[0]
		terms := f.termsFor(o, s.Beneficiary, testFillRecord)
		s.OrderCommitment = f.call(f.verifier, "commitmentOf", s.OrderId, terms)[0].([32]byte)
		// Honest member 0 is the beneficiary and must abstain. Member 5 withholds.
		four := f.proof(s, terms, 1, 1, 2, 3, 4)
		if f.call(f.verifier, "verifyShares", four, big.NewInt(5), terms)[0].(bool) {
			t.Fatal("four signatures unexpectedly clear q+1")
		}
		f.reject(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(four))
		self := f.proof(s, terms, 1, 0, 1, 2, 3, 4)
		if f.call(f.verifier, "verifyShares", self, big.NewInt(5), terms)[0].(bool) {
			t.Fatal("beneficiary signature unexpectedly counted")
		}
		f.reject(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(self))
		if f.call(f.book, "isSpent", s.OrderId)[0].(bool) {
			t.Fatal("failed certificate closed an order")
		}
		// Recovery when member 5 resumes does not bypass abstention.
		five := f.proof(s, terms, 1, 1, 2, 3, 4, 5)
		f.tx(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(five))
		t.Log("n=6 q=4 f=1 member beneficiary: four honest nonbeneficiary signatures cannot settle; recovered only when the withholding member resumed")
	})
	t.Run("registry_accepts_base_quorum_without_raised_quorum_capacity", func(t *testing.T) {
		f := accountableFixtureWithFault(t, 4, 4, 0)
		base, o := f.createOrder()
		s := settlement(base, o)
		terms := f.termsFor(o, s.Beneficiary, common.Hash(testFillRecord))
		all := f.proof(s, terms, 1, 0, 1, 2, 3)
		if !f.call(f.verifier, "verifyShares", all, big.NewInt(4), terms)[0].(bool) {
			t.Fatal("valid full base-quorum certificate rejected")
		}
		f.reject(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(all))
		if f.call(f.book, "isSpent", s.OrderId)[0].(bool) {
			t.Fatal("unavailable raised quorum closed an order")
		}
		t.Log("n=4 q=4 f=0 passes registry base checks but cannot form settlement q+1")
	})
}
