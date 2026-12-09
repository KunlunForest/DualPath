//go:build integration

package main

import (
	"context"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/node"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// Check governance eligibility on actually funded low, medium and large parents.
// The original verifier, epoch, destination commitment and beneficiary stay fixed.
func TestValueTierFundedEpoch(t *testing.T) {
	f := accountableFixtureWithFault(t, 6, 4, 1)
	route := big.NewInt(31338)
	dest := newGasEVM(t, 12, func(_ *node.Config, c *ethconfig.Config) {
		cfg := *c.Genesis.Config
		cfg.ChainID = route
		c.Genesis.Config = &cfg
	})
	vault := dest.deployDest("FillVault")
	cid, err := f.backend.Client().ChainID(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dest.tx(vault, 0, nil, "bindRoute", cid, f.book.address, common.Address{}, common.Address{})
	recipient := common.BytesToHash(f.address(10).Bytes())
	for i, c := range []struct {
		name  string
		gross *big.Int
		need  int
	}{
		{"low", new(big.Int).Div(eth, big.NewInt(20)), 3},
		{"medium", new(big.Int).Div(eth, big.NewInt(2)), 4},
		{"high", new(big.Int).Mul(eth, big.NewInt(2)), 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			lock := f.tx(f.book, 0, c.gross, "createOrderETH", route, recipient, f.deadline(), big.NewInt(int64(i+1)))
			id, o := f.orderLocked(lock)
			net := o.Terms.Amount
			if (net.Cmp(new(big.Int).Div(eth, big.NewInt(10))) <= 0) != (i == 0) || (net.Cmp(eth) <= 0) != (i < 2) {
				t.Fatal("funded amount outside intended tier")
			}
			fill := dest.tx(vault, 7, net, "fillCommittedETH", id, committedFillTerms(cid.Uint64(), f.book.address, o.Terms), lock.TxHash)
			hdr, err := dest.backend.Client().HeaderByNumber(context.Background(), fill.BlockNumber)
			if err != nil {
				t.Fatal(err)
			}
			fields := map[string]interface{}{}
			if err := vault.abi.UnpackIntoMap(fields, "OrderFilled", fill.Logs[0].Data); err != nil {
				t.Fatal(err)
			}
			record := fields["fillTxHash"].([32]byte)
			terms := f.termsFor(o, f.address(7), record)
			s := f.statement(id, o, 2, terms.Beneficiary, record)
			for _, l := range lock.Logs {
				if l.Address == f.book.address && l.Topics[0] == f.book.abi.Events["OrderLocked"].ID {
					s.SourceLogIndex = new(big.Int).SetUint64(uint64(l.Index))
				}
			}
			s.SourceBlock = lock.BlockNumber
			s.SourceBlockHash = lock.BlockHash
			s.SourceTxHash = lock.TxHash
			s.DestinationBlock = fill.BlockNumber
			s.DestinationBlockHash = fill.BlockHash
			s.DestinationTxHash = fill.TxHash
			s.DestinationLogIndex = new(big.Int).SetUint64(uint64(fill.Logs[0].Index))
			s.DestinationTimestamp = new(big.Int).SetUint64(hdr.Time)
			signers := []int{0, 1, 2, 3, 4}
			if c.need < 5 {
				p := f.encode(f.proof(s, terms, 1, signers[:c.need]...))
				f.reject(f.book, 0, nil, "settleOrder", id, terms, p)
				if f.openOrders(f.epoch).Int64() != 1 || f.call(f.book, "isSpent", id)[0].(bool) {
					t.Fatal("unsettled parent lost escrow")
				}
			}
			receipt := f.tx(f.book, 0, nil, "settleOrder", id, terms, f.encode(f.proof(s, terms, 1, signers...)))
			if f.openOrders(f.epoch).Sign() != 0 {
				t.Fatal("settled liability not closed")
			}
			t.Logf("TIER=%s ACTUAL_M=5 PROPOSED_M=%d CREATE=%d FILL=%d SETTLE=%d SETTLED=1", c.name, c.need, lock.GasUsed, fill.GasUsed, receipt.GasUsed)
		})
	}
}
