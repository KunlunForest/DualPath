//go:build integration

package main

// Ad-hoc gas probes: per-leg baseline and the quorum ("optimistic vs
// pessimistic") axis. Delete freely; changes no production code.

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestGasProbe(t *testing.T) {
	for _, cfg := range []struct{ n, q int }{{6, 4}, {7, 5}} {
		for _, scheme := range []uint8{0, 1} {
			r := accountableLifecycle(t, scheme, cfg.n, cfg.q, cfg.n+1, cfg.n+2)
			t.Logf("PROBE %s", r.String())
		}
	}
}

// settleWithSigners rebuilds one order and settles it with exactly k signatures.
func settleWithSigners(t *testing.T, scheme uint8, n, q, k int) uint64 {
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

	signers := make([]int, k)
	for i := range signers {
		signers[i] = i
	}
	proof := f.encode(f.proof(s, terms, scheme, signers...))
	r := f.tx(f.book, 0, nil, "settleOrder", orderID, terms, proof)
	return r.GasUsed
}

func TestGasQuorumProbe(t *testing.T) {
	const n, q = 6, 4
	for _, scheme := range []uint8{0, 1} {
		name := "ECDSA"
		if scheme == 1 {
			name = "BLS"
		}
		for k := q + 1; k <= n; k++ {
			g := func() (out uint64) {
				defer func() {
					if r := recover(); r != nil {
						out = 0
					}
				}()
				return settleWithSigners(t, scheme, n, q, k)
			}()
			if g == 0 {
				t.Logf("QUORUM %-5s n=%d q=%d signers=%d -> rejected", name, n, q, k)
				continue
			}
			t.Logf("QUORUM %-5s n=%d q=%d signers=%d settle=%d", name, n, q, k, g)
		}
	}
}
