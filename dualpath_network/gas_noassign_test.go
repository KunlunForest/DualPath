//go:build integration

package main

// End-to-end cost of the stateless order model: create -> fill -> settle.
//
// 2026-11-23: V2 deliberately has no on-chain assignment transaction. The election
// stays off chain and the settlement certificate names the winner, so the whole
// lifecycle is three transactions. The acceptance bar from the handoff is < 300k gas
// for the three together (the pre-stateless number was 531,987).

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestGasNoAssignmentVariant(t *testing.T) {
	n, q := 4, 3
	f := accountableFixture(t, n, q)
	deadline := f.deadline()
	recipient := common.BytesToHash(f.address(n + 2).Bytes())
	solver := f.address(n + 1)

	create := f.tx(f.book, 0, eth, "createOrderETH", big.NewInt(31338), recipient, deadline, big.NewInt(1))
	orderID, ctx := f.orderLocked(create)
	var logIndex uint64
	for _, l := range create.Logs {
		if l.Address == f.book.address && l.Topics[0] == f.book.abi.Events["OrderLocked"].ID {
			logIndex = uint64(l.Index)
		}
	}

	fill := committedFixtureFill(f, create, n+1)

	s := f.statement(orderID, ctx, 2, solver, common.HexToHash("0xbb"))
	s.SourceBlock = create.BlockNumber
	s.SourceBlockHash = create.BlockHash
	s.SourceTxHash = create.TxHash
	s.SourceLogIndex = new(big.Int).SetUint64(logIndex)
	s.DestinationBlock = fill.BlockNumber
	s.DestinationBlockHash = fill.BlockHash
	s.DestinationTxHash = fill.TxHash
	s.DestinationTimestamp = ctx.Terms.Deadline
	terms := f.termsFor(ctx, solver, common.HexToHash("0xbb"))

	// Unassigned orders settle through the raised-quorum path: q+1 signatures.
	signers := make([]int, 0, q+1)
	for i := 0; i <= q; i++ {
		signers = append(signers, i)
	}
	p := f.proof(s, terms, 0, signers...)
	settle := f.tx(f.book, 0, nil, "settleOrder", orderID, terms, f.encode(p))

	total := create.GasUsed + fill.GasUsed + settle.GasUsed
	t.Logf("stateless/ECDSA n=%d q=%d create=%d fill=%d settle=%d total=%d proof=%dB",
		n, q, create.GasUsed, fill.GasUsed, settle.GasUsed, total, len(f.encode(p)))
	if total >= 300_000 {
		t.Fatalf("end-to-end gas %d exceeds the 300k acceptance bar", total)
	}
}
