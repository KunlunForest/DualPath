//go:build integration

package main

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/node"
)

// Use one vault for every child and two independently funded beneficiary keys.
func TestTrancheLifecycle(t *testing.T) {
	f := fixtureWithBook(t, "TrancheOrderBook", 6, 4, 1)
	route := big.NewInt(31338)
	d := newGasEVM(t, 12, func(_ *node.Config, c *ethconfig.Config) {
		cfg := *c.Genesis.Config
		cfg.ChainID = route
		c.Genesis.Config = &cfg
	})
	v := d.deployDest("FillVault")
	cid, _ := f.backend.Client().ChainID(context.Background())
	d.tx(v, 0, nil, "bindRoute", cid, f.book.address, common.Address{}, common.Address{})
	recipient := common.BytesToHash(f.address(10).Bytes())
	deadline := f.deadline()
	var previousProof []byte
	for _, count := range []int{1, 2, 4} {
		var lock *types.Receipt
		if count == 1 {
			lock = f.tx(f.book, 0, eth, "createOrderETH", route, recipient, deadline, big.NewInt(0))
		} else {
			parts := make([]*big.Int, count)
			for j := range parts {
				parts[j] = new(big.Int).Div(eth, big.NewInt(int64(count)))
			}
			args := []interface{}{common.Address{}, route, recipient, deadline, big.NewInt(int64(count)), parts}
			lock = f.tx(f.book, 0, eth, "createOrder", args...)
			f.reject(f.book, 0, eth, "createOrder", args...)
		}
		var fills, settles uint64
		n := 0
		var payout big.Int
		for _, l := range lock.Logs {
			if l.Address != f.book.address || l.Topics[0] != f.book.abi.Events["OrderLocked"].ID {
				continue
			}
			isolated := *lock
			isolated.Logs = []*types.Log{l}
			id, o := f.orderLocked(&isolated)
			key := 7 + n%2
			ft := committedFillTerms(cid.Uint64(), f.book.address, o.Terms)
			fill := d.tx(v, key, o.Terms.Amount, "fillCommittedETH", id, ft, lock.TxHash)
			d.reject(v, key, o.Terms.Amount, "fillCommittedETH", id, ft, lock.TxHash)
			fields := map[string]interface{}{}
			if err := v.abi.UnpackIntoMap(fields, "OrderFilled", fill.Logs[0].Data); err != nil {
				t.Fatal(err)
			}
			record := fields["fillTxHash"].([32]byte)
			s := f.statement(id, o, 2, f.address(key), record)
			s.SourceBlock = lock.BlockNumber
			s.SourceBlockHash = lock.BlockHash
			s.SourceTxHash = lock.TxHash
			s.SourceLogIndex = new(big.Int).SetUint64(uint64(l.Index))
			s.DestinationBlock = fill.BlockNumber
			s.DestinationBlockHash = fill.BlockHash
			s.DestinationTxHash = fill.TxHash
			header, err := d.backend.Client().HeaderByNumber(context.Background(), fill.BlockNumber)
			if err != nil {
				t.Fatal(err)
			}
			s.DestinationTimestamp = new(big.Int).SetUint64(header.Time)
			s.DestinationLogIndex = new(big.Int).SetUint64(uint64(fill.Logs[0].Index))
			terms := f.termsFor(o, f.address(key), record)
			if previousProof != nil {
				f.reject(f.book, 0, nil, "settleOrder", id, terms, previousProof)
			}
			// The same funded parent is split into 1, 2 or 4 parts. A smaller
			// child must still satisfy the active epoch's settlement threshold.
			for _, voters := range [][]int{{0, 1, 2}, {0, 1, 2, 3}} {
				short := f.encode(f.proof(s, terms, 1, voters...))
				f.reject(f.book, 0, nil, "settleOrder", id, terms, short)
			}
			proof := f.encode(f.proof(s, terms, 1, 0, 1, 2, 3, 4))
			settled := f.tx(f.book, 0, nil, "settleOrder", id, terms, proof)
			f.reject(f.book, 0, nil, "settleOrder", id, terms, proof)
			payout.Add(&payout, new(big.Int).Add(terms.Amount, terms.Fee))
			previousProof = proof
			fills += fill.GasUsed
			settles += settled.GasUsed
			n++
		}
		if n != count || payout.Cmp(eth) != 0 || f.openOrders(f.epoch).Sign() != 0 ||
			f.call(f.book, "openParts", f.address(0))[0].(*big.Int).Sign() != 0 {
			t.Fatal("escrow, quota or liability mismatch")
		}
		t.Logf("PARTS=%d CREATE=%d FILL=%d SETTLE=%d TOTAL=%d", count, lock.GasUsed, fills, settles, lock.GasUsed+fills+settles)
	}
}

func TestFastTierExistingEpochFloor(t *testing.T) {
	f := accountableFixtureWithFault(t, 6, 4, 1)
	s, o := f.createOrder()
	s = settlement(s, o)
	terms := f.termsFor(o, s.Beneficiary, s.FillRecordHash)
	for _, indices := range [][]int{{0, 1, 2}, {0, 1, 2, 3}} {
		f.reject(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(f.proof(s, terms, 1, indices...)))
	}
	f.tx(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(f.proof(s, terms, 1, 0, 1, 2, 3, 4)))
}

func TestTrancheAssetQuotaAndRefund(t *testing.T) {
	f := fixtureWithBook(t, "TrancheOrderBook", 6, 4, 1)
	token := f.deploy("MockERC20")
	route := big.NewInt(31338)
	f.tx(f.verifier, 0, nil, "setRoute", route, token.address, common.HexToAddress("0x1234"), token.address)
	f.tx(f.book, 0, nil, "setMinimumPart", token.address, big.NewInt(1000))
	f.tx(token, 0, nil, "mint", f.address(0), new(big.Int).Mul(eth, big.NewInt(40)))
	f.tx(token, 0, nil, "approve", f.book.address, new(big.Int).Mul(eth, big.NewInt(40)))
	pieces := make([]*big.Int, 16)
	for i := range pieces {
		pieces[i] = new(big.Int).Set(eth)
	}
	args := []interface{}{token.address, route, common.BytesToHash(f.address(10).Bytes()), f.deadline(), big.NewInt(1), pieces}
	first := f.tx(f.book, 0, nil, "createOrder", args...)
	args[4] = big.NewInt(2)
	f.tx(f.book, 0, nil, "createOrder", args...)
	args[4] = big.NewInt(3)
	args[5] = pieces[:2]
	f.reject(f.book, 0, nil, "createOrder", args...)
	id, o := f.orderLocked(first)
	s := refundStatement(f.statement(id, o, 1, o.Terms.User, [32]byte{}), o)
	s.SourceBlock = first.BlockNumber
	s.SourceBlockHash = first.BlockHash
	s.SourceTxHash = first.TxHash
	terms := f.termsFor(o, o.Terms.User, [32]byte{})
	if err := f.backend.AdjustTime(1900 * time.Second); err != nil {
		t.Fatal(err)
	}
	proof := f.encode(f.proof(s, terms, 1, 0, 1, 2, 3))
	f.tx(f.book, 0, nil, "refundCertified", id, terms, proof)
	f.reject(f.book, 0, nil, "refundCertified", id, terms, proof)
	if f.openOrders(f.epoch).Int64() != 31 || f.call(f.book, "openParts", f.address(0))[0].(*big.Int).Int64() != 31 {
		t.Fatal("one child refund must close exactly one funded liability")
	}
}
