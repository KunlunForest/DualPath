package main

import (
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

func receiptStatus(r *types.Receipt) uint64 {
	if r == nil {
		return 0
	}
	return r.Status
}

// A queued prepayment must still be allowed by the source chain. A removed source
// lock is caught by the caller's finality checks; what this guards is the terminal
// case: once an order is settled or refunded its id can never pay out again.
//
// 2026-11-23 stateless revision: there is no on-chain order record to compare the
// queued copy against, so the only remaining chain-side fact is the spent bit.
func canFillCurrentOrder(o *StoredOrder, spent bool) bool {
	if spent || o == nil || o.Amount == "" {
		return false
	}
	if _, err := parseBigDecimal("amount", o.Amount); err != nil {
		return false
	}
	return o.Timeout > 0
}

func (se *SolverEngine) checkSettlementChains(order *StoredOrder) error {
	if err := validateRecordedFinality(se.ctx, se.store, se.sourceClient, se.cfg.SourceChain.ChainID); err != nil {
		return err
	}
	client := se.destinationClients[order.DestinationChain]
	if client == nil {
		return errors.New("unknown settlement destination chain")
	}
	return validateRecordedFinality(se.ctx, se.store, client, order.DestinationChain)
}
func (c *FillVaultContract) FillOrderETHUntil(opts *bind.TransactOpts, id [32]byte, to common.Address, chain uint64, source [32]byte, deadline uint64) (*types.Transaction, error) {
	data, e := c.abi.Pack("fillOrderETHUntil", id, to, new(big.Int).SetUint64(chain), source, new(big.Int).SetUint64(deadline))
	if e != nil {
		return nil, e
	}
	return c.sendTx(opts, data)
}
func (c *FillVaultContract) FillOrderERC20Until(opts *bind.TransactOpts, id [32]byte, token common.Address, amount *big.Int, to common.Address, chain uint64, source [32]byte, deadline uint64) (*types.Transaction, error) {
	data, e := c.abi.Pack("fillOrderERC20Until", id, token, amount, to, new(big.Int).SetUint64(chain), source, new(big.Int).SetUint64(deadline))
	if e != nil {
		return nil, e
	}
	return c.sendTx(opts, data)
}

func (se *SolverEngine) reconcileLoop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.ctx.Done():
			return
		case <-ticker.C:
		}
		if e := validateRecordedFinality(se.ctx, se.store, se.sourceClient, se.cfg.SourceChain.ChainID); e != nil {
			slog.Warn("source reconciliation halted", "error", e)
			continue
		}
		orders, e := se.store.FindOrdersByStatus([]string{StatusSettleIncluded, StatusSettled, StatusAssigned, StatusFilled, StatusFilling, StatusRejected})
		if e != nil {
			continue
		}
		for _, o := range orders {
			if e := se.store.CheckChain(o.DestinationChain); e != nil {
				continue
			}
			spent, e := se.orderBook.IsSpent(common.HexToHash(o.OrderID))
			if e != nil {
				continue
			}
			if spent {
				if !strings.EqualFold(o.Solver, se.fromAddr.Hex()) {
					continue
				}
				// A different relayer may have submitted settlement. Locate its real receipt.
				tx := common.HexToHash(o.SettleTxHash)
				receipt, receiptErr := se.sourceClient.TransactionReceipt(se.ctx, tx)
				canonical := false
				if receiptErr == nil && receipt != nil && receipt.Status == types.ReceiptStatusSuccessful {
					h, err := se.sourceClient.HeaderByNumber(se.ctx, receipt.BlockNumber)
					canonical = err == nil && h.Hash() == receipt.BlockHash
				}
				if !canonical {
					logs, e := se.sourceClient.FilterLogs(se.ctx, ethereum.FilterQuery{FromBlock: new(big.Int).SetUint64(o.SourceBlock), Addresses: []common.Address{se.orderBook.Address()}, Topics: [][]common.Hash{{se.orderBook.ABI().Events["OrderSettled"].ID}, {common.HexToHash(o.OrderID)}}})
					if e != nil || len(logs) == 0 {
						continue
					}
					tx = logs[len(logs)-1].TxHash
					receipt, receiptErr = se.sourceClient.TransactionReceipt(se.ctx, tx)
				}
				if receiptErr != nil || receipt == nil || receipt.Status != types.ReceiptStatusSuccessful {
					continue
				}
				ref := EventRef{ChainID: se.cfg.SourceChain.ChainID, Contract: se.orderBook.Address().Hex(), BlockNumber: receipt.BlockNumber.Uint64(), BlockHash: receipt.BlockHash.Hex(), TxHash: tx.Hex()}
				anchor, e := checkEventFinality(se.ctx, se.sourceClient, se.cfg.SourceChain.Finality, ref)
				if e == nil {
					policy, _ := se.cfg.SourceChain.Finality.normalized()
					if policy.Mode == "finalized" {
						if e = se.store.RecordFinality(ref.ChainID, anchor); e != nil {
							continue
						}
					}
					if e = se.store.UpdateStatus(o.OrderID, StatusSettled, map[string]interface{}{"settleTxHash": tx.Hex(), "settledAt": time.Now().Unix()}); e != nil {
						slog.Error("persist final settlement", "error", e)
					}
				} else if errors.Is(e, ErrNotFinal) {
					se.store.UpdateStatus(o.OrderID, StatusSettleIncluded, map[string]interface{}{"settleTxHash": tx.Hex()})
				}
				continue
			}
			if o.Status == StatusSettleIncluded || o.Status == StatusSettled {
				// Keep the destination fill and certificate. Never repay the user just
				// because the source reimbursement was removed from the canonical chain.
				if e := se.store.UpdateStatus(o.OrderID, StatusFilled, map[string]interface{}{"settleTxHash": "", "error": "source settlement orphaned; retry reimbursement only"}); e == nil {
					se.EnqueueOrder(o)
				}
				continue
			}
			fill, e := se.store.GetFill(o.OrderID)
			if e == nil && fill != nil && strings.EqualFold(fill.Solver, se.fromAddr.Hex()) && o.Status != StatusFilled {
				se.store.UpdateStatus(o.OrderID, StatusFilled, map[string]interface{}{"fillTxHash": fill.FillTxHash, "filledAt": fill.CreatedAt})
				continue
			}
			if o.Status == StatusAssigned && strings.EqualFold(o.Solver, se.fromAddr.Hex()) {
				// A removed destination fill is replayed only after consulting the current
				// source assignment and destination tombstone. The vault enforces one fill.
				se.EnqueueOrder(o)
			}
		}
	}
}
