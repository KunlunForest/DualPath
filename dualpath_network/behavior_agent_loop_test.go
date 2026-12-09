//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBehaviorAgentLocalLoop(t *testing.T) {
	model, base := os.Getenv("DUALPATH_AGENT_MODEL"), os.Getenv("DUALPATH_BEHAVIOR_LOOP_OUTPUT")
	if model == "" || base == "" {
		t.Skip("set model and loop output")
	}
	x, sourceURL, destinationURL := learningAgentFixture(t)
	f, d := x.f, x.d
	ctx := context.Background()
	sb, _ := f.backend.Client().BalanceAt(ctx, f.address(7), nil)
	db, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	fixedSourceReserve := new(big.Int).Sub(sb, big.NewInt(400000000000000000))
	fixedDestinationReserve := new(big.Int).Sub(db, big.NewInt(1900000000000000000))
	historyEvents := []map[string]interface{}{}
	for round := 0; round < 3; round++ {
		output := filepath.Join(base, fmt.Sprintf("round_%d", round))
		if e := os.MkdirAll(output, 0755); e != nil {
			t.Fatal(e)
		}
		x.ids = nil
		write := func(name string, value interface{}) {
			raw, e := json.MarshalIndent(value, "", "  ")
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(output, name), raw, 0600); e != nil {
				t.Fatal(e)
			}
		}
		minFee := big.NewInt(5_000_000_000_000_000)
		f.tx(f.book, 0, nil, "updateFeeParams", big.NewInt(0), big.NewInt(0), big.NewInt(0), minFee)
		type candidate struct {
			id      common.Hash
			o       orderContext
			receipt *types.Receipt
		}
		candidates := map[string]candidate{}
		var orders []map[string]interface{}
		for i, value := range []int64{150_000_000_000_000_000, 200_000_000_000_000_000, 300_000_000_000_000_000, 450_000_000_000_000_000} {
			r := f.tx(f.book, 0, big.NewInt(value), "createOrderETH", big.NewInt(31339), common.BytesToHash(f.address(8).Bytes()), f.deadline(), big.NewInt(int64(80000+round*100+i)))
			id, o := f.orderLocked(r)
			candidates[id.Hex()] = candidate{id, o, r}
			orders = append(orders, map[string]interface{}{
				"order_id": id.Hex(), "epoch": o.Epoch.Uint64(), "status": "PENDING", "assigned_solver": nil,
				"destination_chain": 31339, "recipient": strings.ToLower(f.address(8).Hex()), "amount_wei": o.Terms.Amount.String(), "fee_wei": o.Terms.Fee.String(),
				"timeout": o.Terms.Deadline.Int64(), "source_block": r.BlockNumber.Uint64(), "source_canonical": true, "source_finalized": false,
				"destination_canonical": false, "destination_finalized": false, "fill_gas": 300000, "settle_gas": 400000, "estimated_settlement_blocks": 18,
				"eligible_source_block": nil, "single_certificate_observed": false})
		}
		f.backend.Commit()
		f.backend.Commit()
		head, _ := f.backend.Client().HeaderByNumber(ctx, nil)
		sb, _ := f.backend.Client().BalanceAt(ctx, f.address(7), nil)
		db, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
		// Fixture wallets contain development funds. Protect the excess with hard
		// reserves so the admitted round has a bounded spendable budget.
		sr := fixedSourceReserve
		dr := fixedDestinationReserve
		policy := map[string]interface{}{"version": 1, "solver": strings.ToLower(f.address(7).Hex()), "source_chain_id": 1337, "supported_destination_chains": []int{31339},
			"max_order_wei": "350000000000000000", "max_inflight_wei": "550000000000000000", "min_profit_wei": "1000000000000", "min_confirmations": 2,
			"native_reserve_wei": map[string]string{"1337": sr.String(), "31339": dr.String()}, "max_snapshot_age_seconds": 30, "max_batch_wait_blocks": 3, "max_batch_orders": 8}
		snapshot := map[string]interface{}{"version": 1, "sequence": 1, "observed_at": time.Now().Unix(), "source_head": head.Number.Uint64(), "source_head_hash": head.Hash().Hex(),
			"solver": strings.ToLower(f.address(7).Hex()), "source_chain_id": 1337, "portfolio_complete": true, "inflight_wei": "0", "orders": orders, "batch_certificates": []interface{}{},
			"chains": []map[string]interface{}{{"chain_id": 1337, "healthy": true, "native_asset": "ETH", "free_native_wei": sb.String(), "gas_price_wei": "1000000000"},
				{"chain_id": 31339, "healthy": true, "native_asset": "ETH", "free_native_wei": db.String(), "gas_price_wei": "1000000000"}}}
		// Historical features are derived from the actual source order receipts.
		// No future fills, settlement times, or attack labels enter the planner.
		var history []map[string]interface{}
		for offset := int64(11); offset >= 0; offset-- {
			block := head.Number.Int64() - offset
			amount := new(big.Int)
			count := 0
			for _, c := range candidates {
				if c.receipt.BlockNumber.Int64() == block {
					amount.Add(amount, c.o.Terms.Amount)
					count++
				}
			}
			ethAmount, _ := new(big.Float).Quo(new(big.Float).SetInt(amount), big.NewFloat(1e18)).Float64()
			history = append(history, map[string]interface{}{"amount_eth": ethAmount, "count": count})
		}
		request := map[string]interface{}{"snapshot": snapshot, "operator_policy": policy, "context": map[string]interface{}{"destination_initial": int64(2_000_000_000_000_000_000),
			"backlog": 0, "ewma": 18, "recent_volume": 1.1, "source_surplus_wei": int64(400_000_000_000_000_000), "incoming_wei": 0,
			"arrival_history": history, "settlement_ewma": 13, "active_positions": []interface{}{}, "incoming_transfers": []interface{}{},
			"transfer_delay_blocks": 5, "transfer_fee_wei": int64(120_000_000_000_000)}}
		// Use actual source block heights in two-block bins, matching pretraining.
		behaviorActors := map[string]string{}
		behaviorFeatures := map[string][]float64{}
		for _, c := range candidates {
			actor := strings.ToLower(c.o.Terms.User.Hex())
			behaviorActors[c.id.Hex()] = actor
			historyEvents = append(historyEvents, map[string]interface{}{"block": c.receipt.BlockNumber.Uint64(), "actor": actor, "amount": c.o.Terms.Amount, "order_id": c.id.Hex()})
		}
		for _, actor := range behaviorActors {
			counts := make([]float64, 12)
			amounts := make([]float64, 12)
			for _, ev := range historyEvents {
				lag := int64(head.Number.Uint64()/2) - int64(ev["block"].(uint64)/2)
				if ev["actor"].(string) == actor && lag >= 0 && lag < 12 {
					amount, _ := new(big.Float).Quo(new(big.Float).SetInt(ev["amount"].(*big.Int)), big.NewFloat(1e18)).Float64()
					amounts[11-lag] += amount
					counts[11-lag]++
				}
			}
			values := []float64{}
			for i := 0; i < 12; i++ {
				values = append(values, math.Log1p(amounts[i]/.1), math.Log1p(counts[i]))
			}
			behaviorFeatures[actor] = values
		}
		request["context"].(map[string]interface{})["order_actors"] = behaviorActors
		request["context"].(map[string]interface{})["actor_features"] = behaviorFeatures
		request["context"].(map[string]interface{})["actor_exposure_wei"] = map[string]string{}
		write("agent_request.json", request)
		raw, _ := json.Marshal(request)
		proposer := "agent_solver.behavior.propose"
		if proposer == "" {
			proposer = "agent_solver.liquidity_control.propose"
		}
		if proposer != "agent_solver.liquidity_control.propose" && proposer != "agent_solver.liquidity_predictive.propose" && proposer != "agent_solver.behavior.propose" {
			t.Fatal("unsupported local demo proposer")
		}
		command := exec.Command("python3", "-m", proposer, "--model", model)
		command.Dir = filepath.Join("..", "solver")
		command.Stdin = bytes.NewReader(raw)
		result, e := command.CombinedOutput()
		if e != nil {
			t.Fatalf("trained agent proposal failed: %v: %s", e, result)
		}
		if e = os.WriteFile(filepath.Join(output, "agent_plan.json"), result, 0600); e != nil {
			t.Fatal(e)
		}
		var plan struct {
			Accepted []struct {
				Kind    string `json:"kind"`
				OrderID string `json:"order_id"`
			} `json:"accepted_proposals"`
			Profile int `json:"selected_profile"`
		}
		if e = json.Unmarshal(result, &plan); e != nil {
			t.Fatal(e)
		}
		if len(plan.Accepted) < 2 {
			t.Fatalf("expected at least two feasible local demo orders, got %d", len(plan.Accepted))
		}
		vaultAddress := common.HexToAddress(x.solver.cfg.Contracts.FillVaults[31339])
		a, _ := d.destinationArtifact("FillVault")
		vault := &evmContract{vaultAddress, a, bind.NewBoundContract(vaultAddress, a, d.backend.Client(), d.backend.Client(), d.backend.Client())}
		selectedAmount := new(big.Int)
		var receipts []map[string]interface{}
		for _, action := range plan.Accepted {
			c, ok := candidates[action.OrderID]
			if !ok || action.Kind != "claim" {
				t.Fatal("agent returned an unknown or unauthorized action")
			}
			selectedAmount.Add(selectedAmount, c.o.Terms.Amount)
			if selectedAmount.Cmp(big.NewInt(550_000_000_000_000_000)) > 0 || c.o.Terms.Amount.Cmp(big.NewInt(350_000_000_000_000_000)) > 0 {
				t.Fatal("operator budget violated")
			}
			fill := d.tx(vault, 7, c.o.Terms.Amount, "fillCommittedETH", c.id, committedFillTerms(1337, f.book.address, c.o.Terms), c.receipt.TxHash)
			record, e := ParseFillTxHash(vault.abi, vault.address, fill, c.id)
			if e != nil {
				t.Fatal(e)
			}
			var lockLog, fillLog *types.Log
			for _, l := range c.receipt.Logs {
				if l.Address == f.book.address {
					lockLog = l
				}
			}
			for _, l := range fill.Logs {
				if l.Address == vault.address {
					fillLog = l
				}
			}
			sh, _ := x.solver.sourceClient.HeaderByNumber(ctx, c.receipt.BlockNumber)
			dh, _ := d.backend.Client().HeaderByNumber(ctx, fill.BlockNumber)
			order := &StoredOrder{OrderID: c.id.Hex(), User: c.o.Terms.User.Hex(), Token: c.o.Terms.Token.Hex(), Amount: c.o.Terms.Amount.String(), Fee: c.o.Terms.Fee.String(), DestinationChain: 31339,
				Recipient: common.Hash(c.o.Terms.Recipient).Hex(), Solver: f.address(7).Hex(), Status: StatusFilled, SourceTxHash: c.receipt.TxHash.Hex(), SourceBlock: c.receipt.BlockNumber.Uint64(), Timeout: c.o.Terms.Deadline.Int64(), Salt: c.o.Terms.Salt.String(), Epoch: c.o.Epoch.Uint64()}
			lock := &StoredLock{OrderID: order.OrderID, User: order.User, Token: order.Token, Amount: order.Amount, Fee: order.Fee, DestinationChain: 31339, Recipient: order.Recipient, SourceTxHash: order.SourceTxHash, SourceBlock: order.SourceBlock, Deadline: order.Timeout, Salt: order.Salt, Epoch: order.Epoch}
			paid := &StoredFill{OrderID: c.id.Hex(), Solver: order.Solver, Token: order.Token, Amount: order.Amount, Recipient: f.address(8).Hex(), SourceChainID: 1337, FillTxHash: common.Hash(record).Hex(), FillBlock: fill.BlockNumber.Uint64(), FillTx: fill.TxHash.Hex()}
			for _, ve := range x.validators {
				if e = ve.store.commitObservedBlock(1337, sh, []observedEvent{{Log: *lockLog, Kind: "lock", OrderID: c.id.Hex(), Order: order, Lock: lock}}); e != nil {
					t.Fatal(e)
				}
				if e = ve.store.commitObservedBlock(31339, dh, []observedEvent{{Log: *fillLog, Kind: "fill", OrderID: c.id.Hex(), Fill: paid}}); e != nil {
					t.Fatal(e)
				}
				if e = ve.store.UpdateStatus(c.id.Hex(), StatusFilled, map[string]interface{}{"fillTxHash": common.Hash(record).Hex()}); e != nil {
					t.Fatal(e)
				}
			}
			x.ids = append(x.ids, c.id.Hex())
			receipts = append(receipts, map[string]interface{}{"order_id": c.id.Hex(), "create_tx": c.receipt.TxHash.Hex(), "fill_tx": fill.TxHash.Hex(), "create_gas": c.receipt.GasUsed, "fill_gas": fill.GasUsed})
		}
		var beforeWindows, beforeShares int
		_ = x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_windows`).Scan(&beforeWindows)
		_ = x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_shares`).Scan(&beforeShares)
		if e = x.solver.settlementStep(); e != nil {
			t.Fatal(e)
		}
		var windows int
		_ = x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_windows`).Scan(&windows)
		if windows != beforeWindows {
			t.Fatal("settlement began before dual-chain finality")
		}
		x.finalize(t)
		x.deliverSingles(t)
		if e = x.solver.settlementStep(); e != nil {
			t.Fatal(e)
		}
		waitBatchCondition(t, func() bool {
			var n int
			_ = x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_shares`).Scan(&n)
			return n >= beforeShares+5
		})
		if e = x.solver.settlementStep(); e != nil {
			t.Fatal(e)
		}
		waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.SettleTxHash != "" })
		f.backend.Commit()
		waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.Status == StatusSettleIncluded })
		first, _ := x.solver.store.GetOrder(x.ids[0])
		settleReceipt, e := f.backend.Client().TransactionReceipt(ctx, common.HexToHash(first.SettleTxHash))
		if e != nil {
			t.Fatal(e)
		}
		for _, id := range x.ids {
			if !f.call(f.book, "isSpent", common.HexToHash(id))[0].(bool) {
				t.Fatal("selected order was not settled")
			}
		}
		for id, c := range candidates {
			found := false
			for _, chosen := range x.ids {
				found = found || chosen == id
			}
			if !found && f.call(f.book, "isSpent", c.id)[0].(bool) {
				t.Fatal("unselected escrow was spent")
			}
		}
		summary := map[string]interface{}{"status": "verified", "source_rpc": sourceURL, "destination_rpc": destinationURL, "source_chain_id": 1337, "destination_chain_id": 31339,
			"order_book": f.book.address.Hex(), "verifier": f.verifier.address.Hex(), "committee_registry": f.registry.address.Hex(), "fill_vault": vault.address.Hex(),
			"solver": f.address(7).Hex(), "trained_model": model, "proposer": proposer, "selected_profile": plan.Profile, "selected_orders": len(x.ids), "selected_principal_wei": selectedAmount.String(),
			"offered_orders": len(candidates), "settle_tx": first.SettleTxHash, "settle_gas": settleReceipt.GasUsed, "bls_signers": 5, "n": 6, "q": 4, "f": 1, "transactions": receipts,
			"finality_gate_verified": true, "unselected_escrow_preserved": true, "round": round, "scope": "three-round same-wallet local agent loop; actual receipt inputs and committed fills; no public Ethereum deployment"}
		write("deployment.json", summary)
		t.Logf("trained agent selected %d/%d orders, %s wei; five BLS HTTP shares settled on independent chains", len(x.ids), len(candidates), selectedAmount)

		// Observe settled balances before the next decision. No capital injection.
		balance, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
		if balance.Cmp(fixedDestinationReserve) < 0 {
			t.Fatal("fixed capital reserve violated")
		}
		write("feedback.json", map[string]interface{}{"destination_balance_wei": balance.String(), "fixed_destination_reserve_wei": fixedDestinationReserve.String(), "same_wallet": true, "capital_injected_wei": "0"})
	}
}
