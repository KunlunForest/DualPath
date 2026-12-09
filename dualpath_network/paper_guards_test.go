//go:build integration

package main

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestBLSPayoutRejectsCallbackReplay(t *testing.T) {
	f := accountableFixture(t, 4, 3)
	receiver := f.deploy("PayoutReplayHarness")
	base, order := f.createOrder()
	statement := settlement(base, order)
	statement.Beneficiary = receiver.address
	terms := f.termsFor(order, receiver.address, testFillRecord)
	proof := f.encode(f.proof(statement, terms, 1, 0, 1, 2, 3))
	data, err := f.book.abi.Pack("settleOrder", statement.OrderId, terms, proof)
	if err != nil {
		t.Fatal(err)
	}
	f.tx(receiver, 0, nil, "arm", f.book.address, data)
	f.tx(f.book, 0, nil, "settleOrder", statement.OrderId, terms, proof)
	if f.call(receiver, "attempts")[0].(*big.Int).Int64() != 1 || f.call(receiver, "replaySucceeded")[0].(bool) {
		t.Fatal("callback replay was not rejected")
	}
	expected := new(big.Int).Add(order.Terms.Amount, order.Terms.Fee)
	if f.balanceOf(receiver.address).Cmp(expected) != 0 || f.openOrders(order.Epoch).Sign() != 0 {
		t.Fatal("callback changed payout or liability")
	}
}

func TestBLSCertificateCannotReplayAcrossVerifierDeployments(t *testing.T) {
	f := accountableFixture(t, 4, 3)
	base, order := f.createOrder()
	statement := settlement(base, order)
	terms := f.termsFor(order, f.address(9), testFillRecord)
	proof := f.proof(statement, terms, 1, 0, 1, 2, 3)
	other := f.deploy("AccountableVerifier", f.registry.address)
	f.tx(other, 0, nil, "bindOrderBook", f.book.address)
	f.tx(other, 0, nil, "setRoute", big.NewInt(31338), common.Address{}, common.HexToAddress("0x1234"), common.Address{})
	if !f.call(f.verifier, "verifyShares", proof, big.NewInt(4), terms)[0].(bool) {
		t.Fatal("valid control rejected")
	}
	if f.call(other, "verifyShares", proof, big.NewInt(4), terms)[0].(bool) {
		t.Fatal("deployment-domain replay accepted")
	}
}

func TestBLSRaisedQuorumWithWithholdingAndBeneficiary(t *testing.T) {
	// n=8,q=5,f=1: six signatures still exist after one faulty member
	// withholds and the honest beneficiary abstains. n=4,q=3,f=1 lacks
	// that margin, so the small gas control is not a liveness claim.
	f := accountableFixtureWithFault(t, 8, 5, 1)
	base, order := f.createOrder()
	statement := settlement(base, order)
	statement.Beneficiary = f.members[0]
	terms := f.termsFor(order, f.members[0], testFillRecord)
	proof := f.encode(f.proof(statement, terms, 1, 1, 2, 3, 4, 5, 6))
	r := f.tx(f.book, 0, nil, "settleOrder", statement.OrderId, terms, proof)
	t.Logf("n=8 q=5 f=1: settlement succeeds with beneficiary abstaining and one withholding member; gas=%d", r.GasUsed)
}

func TestGasBLSIndependentCommitteeWithWithholding(t *testing.T) {
	// Five of six sign; the sixth can withhold. Solver is outside committee.
	result := accountableLifecycle(t, 1, 6, 4, 7, 8)
	t.Logf("withholding-margin f=1 independent solver: %s", result.String())
}
