//go:build integration

package main

import (
	"encoding/json"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/eth/tracers"
	"github.com/ethereum/go-ethereum/node"
	"math/big"
	"sync"
	"testing"
)

type costTrace struct {
	Reads, Writes, ReadGas, WriteGas uint64
	PrecompileCalls                  map[string]uint64
}

// Observe actual imported transactions, not eth_estimateGas. This also pins one
// same-message aggregate verification: one 768-byte pairing and two G1 maps.
func TestOrderOpcodeBudget(t *testing.T) {
	var mu sync.Mutex
	traces := map[common.Hash]*costTrace{}
	var current *costTrace
	tracers.LiveDirectory.Register("dualpath-gas-budget", func(json.RawMessage) (*tracing.Hooks, error) {
		return &tracing.Hooks{
			OnTxStart: func(_ *tracing.VMContext, tx *types.Transaction, _ common.Address) {
				mu.Lock()
				defer mu.Unlock()
				current = &costTrace{PrecompileCalls: map[string]uint64{}}
				traces[tx.Hash()] = current
			},
			OnOpcode: func(_ uint64, op byte, _, cost uint64, _ tracing.OpContext, _ []byte, _ int, _ error) {
				mu.Lock()
				defer mu.Unlock()
				if current == nil {
					return
				}
				if op == 0x54 {
					current.Reads++
					current.ReadGas += cost
				}
				if op == 0x55 {
					current.Writes++
					current.WriteGas += cost
				}
			},
			OnEnter: func(_ int, _ byte, _ common.Address, to common.Address, input []byte, _ uint64, _ *big.Int) {
				mu.Lock()
				defer mu.Unlock()
				if current == nil || to.Big().Cmp(big.NewInt(17)) > 0 {
					return
				}
				current.PrecompileCalls[to.Hex()]++
				if to == common.BigToAddress(big.NewInt(15)) && len(input) != 768 {
					t.Errorf("pairing input is %d, want two terms", len(input))
				}
			},
			OnTxEnd: func(_ *types.Receipt, _ error) { mu.Lock(); current = nil; mu.Unlock() },
		}, nil
	})
	f := accountableFixture(t, 4, 3, func(_ *node.Config, c *ethconfig.Config) { c.VMTrace = "dualpath-gas-budget" })
	deadline := f.deadline()
	create := f.tx(f.book, 0, eth, "createOrderETH", big.NewInt(31338), common.BytesToHash(f.address(10).Bytes()), deadline, big.NewInt(41))
	id, order := f.orderLocked(create)
	fill := committedFixtureFill(f, create, 9, func(_ *node.Config, c *ethconfig.Config) { c.VMTrace = "dualpath-gas-budget" })
	terms := f.termsFor(order, f.address(9), testFillRecord)
	s := f.statement(id, order, 2, f.address(9), testFillRecord)
	s.SourceBlock = create.BlockNumber
	s.SourceBlockHash = create.BlockHash
	s.SourceTxHash = create.TxHash
	s.DestinationBlock = fill.BlockNumber
	s.DestinationBlockHash = fill.BlockHash
	s.DestinationTxHash = fill.TxHash
	s.DestinationTimestamp = deadline
	settle := f.tx(f.book, 0, nil, "settleOrder", id, terms, f.encode(f.proof(s, terms, 1, 0, 1, 2, 3)))
	mu.Lock()
	defer mu.Unlock()
	for i, r := range []*types.Receipt{create, fill, settle} {
		tr := traces[r.TxHash]
		if tr == nil {
			t.Fatal("transaction was not traced")
		}
		encoded, _ := json.Marshal(tr)
		t.Logf("%s gasUsed=%d opcodes=%s", []string{"create", "fill", "settle"}[i], r.GasUsed, encoded)
	}
	tr := traces[settle.TxHash]
	if tr.PrecompileCalls[common.BigToAddress(big.NewInt(15)).Hex()] != 1 || tr.PrecompileCalls[common.BigToAddress(big.NewInt(16)).Hex()] != 2 || tr.PrecompileCalls[common.BigToAddress(big.NewInt(17)).Hex()] != 0 {
		t.Fatal("settlement repeated signature verification or used the wrong hash-to-curve group")
	}
}
