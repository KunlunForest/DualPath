package main

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// 2026-11-23 stateless: the queued-fill guard can no longer compare the queued copy
// against an on-chain order record (there is none). What remains is the spent bit:
// an order that already reached a terminal state can never pay out again.
func TestQueuedFillRejectsTerminalOrder(t *testing.T) {
	o := &StoredOrder{Amount: "100", Token: common.Address{}.Hex(), DestinationChain: 2, Recipient: common.HexToHash("0xabcd").Hex(), Timeout: 200}
	if !canFillCurrentOrder(o, false) {
		t.Fatal("live order rejected")
	}
	if canFillCurrentOrder(o, true) {
		t.Fatal("spent order allowed another payment")
	}
	for _, broken := range []*StoredOrder{
		nil,
		{Amount: "", Timeout: 200},
		{Amount: "not-a-number", Timeout: 200},
		{Amount: "100", Timeout: 0},
	} {
		if canFillCurrentOrder(broken, false) {
			t.Fatal("order without usable terms allowed a payment")
		}
	}
}

func TestShareJournalRetainsBothConflictingStatements(t *testing.T) {
	s := testStore(t)
	id := common.HexToHash("0xabcd")
	member := common.HexToAddress("0x1234")
	terms := OrderTerms{Beneficiary: member, Amount: big.NewInt(100), Chain: big.NewInt(31338), Deadline: big.NewInt(1)}
	statement := newStatement(big.NewInt(1), id, common.HexToHash("0xcafe"), 2, terms)
	a := CommitteeShare{Statement: statement, Scheme: 0, Index: 0, Signature: "0x01"}
	b := a
	b.Statement.Kind = 3
	first, second := common.HexToHash("0x01"), common.HexToHash("0x02")
	for _, entry := range []struct {
		digest common.Hash
		share  CommitteeShare
	}{{first, a}, {first, a}, {second, b}} {
		if err := s.saveShare(entry.digest, member, entry.share); err != nil {
			t.Fatal(err)
		}
	}
	groups, err := s.certificateGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || len(groups[first.Hex()]) != 1 || len(groups[second.Hex()]) != 1 {
		t.Fatal("duplicate delivery or conflicting statement overwrote evidence")
	}
}
