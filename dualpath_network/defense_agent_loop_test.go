//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefenseAgentLocalLoop(t *testing.T) {
	model, base := os.Getenv("DUALPATH_DEFENSE_MODEL"), os.Getenv("DUALPATH_DEFENSE_LOOP_OUTPUT")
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
	executionReceipts := []map[string]interface{}{}
	serviceMode := os.Getenv("DUALPATH_SERVICE_FREEZE") != ""
	scopedMode := os.Getenv("DUALPATH_SCOPED_FREEZE") != ""
	warningMode := serviceMode || scopedMode || os.Getenv("DUALPATH_EARLY_WARNING_LOOP") == "1"
	consequenceModel := warningMode || os.Getenv("DUALPATH_PLAN_CONSEQUENCE_LOOP") == "1"
	var warningReceipts []map[string]interface{}
	var warningAlerts []warningAnchor
	exerciseDispatch := consequenceModel && os.Getenv("DUALPATH_PLAN_DISPATCH_EXERCISE") == "1"
	expectedHash := ""
	scope := "three-round same-wallet local pretrained-GRU loop with committed fills and BLS settlement"
	if consequenceModel {
		content, e := os.ReadFile(model)
		if e != nil {
			t.Fatal(e)
		}
		expectedHash = fmt.Sprintf("%x", sha256.Sum256(content))
		scope = "trained plan-consequence admission and finalized BLS settlement on two local EVMs; inventory disabled"
	}
	if warningMode {
		scope = "frozen early-warning detector on two local EVMs with bounded admission and canonical receipt feedback"
	}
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
		// Only receipts already observed on the source chain enter the model.
		for _, c := range candidates {
			observed, err := f.backend.Client().HeaderByNumber(ctx, c.receipt.BlockNumber)
			if err != nil {
				t.Fatal(err)
			}
			historyEvents = append(historyEvents, map[string]interface{}{
				"timestamp": observed.Time, "destination_chain": 31339,
				"actor":      strings.ToLower(c.o.Terms.User.Hex()),
				"amount_wei": c.o.Terms.Amount.String(), "order_id": c.id.Hex(),
			})
		}
		request := map[string]interface{}{
			"snapshot": snapshot, "operator_policy": policy,
			"context": map[string]interface{}{
				"flow_events": historyEvents, "flow_observed_at": head.Time,
				"block_seconds": 1,
			},
		}
		if consequenceModel {
			request["context"].(map[string]interface{})["execution_receipts"] = executionReceipts
		}
		if warningMode {
			warningContext := request["context"].(map[string]interface{})
			warningContext["warning_receipts"] = canonicalWarningReceipts(t, f, d, warningReceipts)
			warningContext["warning_alerts"] = canonicalWarningHistory(t, f, warningAlerts)
		}
		write("agent_request.json", request)
		raw, _ := json.Marshal(request)
		proposer := "agent_solver.defense.propose"
		if consequenceModel {
			proposer = "agent_solver.defense_next.local_plan_adapter"
		}
		if warningMode {
			proposer = "agent_solver.defense_next.local_warning_adapter"
		}
		if scopedMode {
			proposer = "agent_solver.defense_next.local_scoped_adapter"
			scope = "receipt-scoped solver admission and finalized settlement on two local EVMs"
		}
		if serviceMode {
			proposer = "agent_solver.defense_next.local_service_graph"
			scope = "trained service graph, guarded admission and finalized local settlement"
		}
		python := os.Getenv("DUALPATH_DEFENSE_PYTHON")
		if python == "" {
			t.Fatal("set DUALPATH_DEFENSE_PYTHON to the isolated NumPy environment")
		}
		plannerContext, cancelPlanner := context.WithTimeout(ctx, 20*time.Second)
		command := exec.CommandContext(plannerContext, python, "-m", proposer, "--model", model)
		if exerciseDispatch {
			command.Args = append(command.Args, "--exercise-dispatch")
		}
		if config := os.Getenv("DUALPATH_DEFENSE_CONFIG"); config != "" && !consequenceModel {
			command.Args = append(command.Args, "--config", config)
		}
		command.Dir = filepath.Join("..", "solver")
		command.Stdin = bytes.NewReader(raw)
		processStarted := time.Now()
		result, e := command.CombinedOutput()
		cancelPlanner()
		processMilliseconds := float64(time.Since(processStarted).Microseconds()) / 1000
		if e != nil {
			t.Fatalf("trained agent proposal failed: %v: %s", e, result)
		}
		if e = os.WriteFile(filepath.Join(output, "agent_plan.json"), result, 0600); e != nil {
			t.Fatal(e)
		}
		if warningMode {
			result, warningAlerts = recoverWarningPlan(t, f, request, result, warningAlerts, python, model, proposer, exerciseDispatch, write)
			if e = os.WriteFile(filepath.Join(output, "agent_plan.json"), result, 0600); e != nil {
				t.Fatal(e)
			}
		}
		var plan struct {
			Accepted []struct {
				Kind    string `json:"kind"`
				OrderID string `json:"order_id"`
			} `json:"accepted_proposals"`
			Profile                   int           `json:"selected_profile"`
			Forecast                  [][][]float64 `json:"economic_forecast"`
			ModelType                 string        `json:"model_type"`
			ModelHash                 string        `json:"model_sha256"`
			MatureEvents              int           `json:"mature_receipt_events"`
			PlanningMS                float64       `json:"planning_ms"`
			ObservedExecutionReceipts int           `json:"observed_execution_receipts"`
			ReceiptFeatureBlocks      int           `json:"receipt_feature_blocks"`
			Selection                 struct {
				Scores   []float64 `json:"scores"`
				Rule     string    `json:"rule"`
				Fallback *string   `json:"fallback"`
			} `json:"selection"`
		}
		if e = json.Unmarshal(result, &plan); e != nil {
			t.Fatal(e)
		}
		if consequenceModel {
			expectedType := "trained_plan_consequences_v2"
			if warningMode {
				expectedType = "trained_event_warning_v1"
			}
			if scopedMode {
				expectedType = "trained_event_scoped_v2"
			}
			if serviceMode {
				expectedType = "dualpath_service_graph_v3"
			}
			if plan.ModelType != expectedType || plan.ModelHash != expectedHash ||
				len(plan.Selection.Scores) < 2 || plan.ObservedExecutionReceipts != round {
				t.Fatal("missing trained consequence scores, expected weights or earlier execution receipts")
			}
			if round > 0 && plan.ReceiptFeatureBlocks == 0 {
				t.Fatal("earlier paid receipts did not enter the model observation window")
			}
			if exerciseDispatch && !warningMode && plan.Profile == 0 {
				t.Fatal("local engineering fixture did not dispatch a learned alternative")
			}
		} else {
			if plan.ModelType != "pretrained_causal_gru" || len(plan.Forecast) != 3 || len(plan.ModelHash) != 64 {
				t.Fatal("missing trained neural forecast evidence")
			}
			if round > 0 && plan.MatureEvents == 0 {
				t.Fatal("later decisions did not consume completed historical receipt bins")
			}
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
			// Bind the signed fill envelope to the trusted snapshot's reservation.
			fillOpts := d.opts(7, c.o.Terms.Amount)
			if e = applyDefenseGasBudget(fillOpts, 300000, big.NewInt(1_000_000_000), big.NewInt(100_000_000), big.NewInt(300_000_000_000_000)); e != nil {
				t.Fatal(e)
			}
			fillTx, e := vault.bound.Transact(fillOpts, "fillCommittedETH", c.id, committedFillTerms(1337, f.book.address, c.o.Terms), c.receipt.TxHash)
			if e != nil {
				t.Fatal(e)
			}
			fill := d.mined(fillTx)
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
			if warningMode {
				warningReceipts = append(warningReceipts, warningReceipt(c.id.Hex(), "paid", 31339, fill, strings.ToLower(f.address(8).Hex())))
			}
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
			"solver": f.address(7).Hex(), "trained_model": model, "model_sha256": plan.ModelHash, "mature_receipt_events": plan.MatureEvents, "planning_ms": plan.PlanningMS, "proposer": proposer, "selected_profile": plan.Profile, "selected_orders": len(x.ids), "selected_principal_wei": selectedAmount.String(),
			"offered_orders": len(candidates), "settle_tx": first.SettleTxHash, "settle_gas": settleReceipt.GasUsed, "bls_signers": 5, "n": 6, "q": 4, "f": 1, "transactions": receipts,
			"finality_gate_verified": true, "unselected_escrow_preserved": true, "fill_gas_envelope_capped": true, "planner_process_ms": processMilliseconds, "round": round, "scope": scope,
			"observed_execution_receipts": plan.ObservedExecutionReceipts, "selected_rule": plan.Selection.Rule,
			"receipt_feature_blocks": plan.ReceiptFeatureBlocks, "engineering_dispatch_exercise": exerciseDispatch,
			"fallback": plan.Selection.Fallback}
		if consequenceModel {
			boundary, err := f.backend.Client().HeaderByNumber(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if warningMode {
				for _, entry := range warningReceipts {
					if _, stamped := entry["visible_at"]; !stamped {
						entry["visible_at"] = boundary.Time
						entry["visible_anchor"] = boundary.Hash().Hex()
						entry["source_observed_height"] = boundary.Number.Uint64()
					}
				}
			}
			settleFees := new(big.Int)
			seen := map[string]bool{}
			for _, id := range x.ids {
				state, err := x.solver.store.GetOrder(id)
				if err != nil {
					t.Fatal(err)
				}
				if warningMode {
					receipt, err := f.backend.Client().TransactionReceipt(ctx, common.HexToHash(state.SettleTxHash))
					if err != nil {
						t.Fatal(err)
					}
					entry := warningReceipt(id, "settled", 1337, receipt, strings.ToLower(f.address(8).Hex()))
					// A batch fee is charged once across its member-order references.
					if seen[state.SettleTxHash] {
						entry["fee_wei"] = "0"
					}
					entry["visible_at"], entry["source_observed_height"] = boundary.Time, boundary.Number.Uint64()
					entry["visible_anchor"] = boundary.Hash().Hex()
					warningReceipts = append(warningReceipts, entry)
				}
				if seen[state.SettleTxHash] {
					continue
				}
				seen[state.SettleTxHash] = true
				txReceipt, err := f.backend.Client().TransactionReceipt(ctx, common.HexToHash(state.SettleTxHash))
				if err != nil {
					t.Fatal(err)
				}
				settleFees.Add(settleFees, new(big.Int).Mul(new(big.Int).SetUint64(txReceipt.GasUsed), txReceipt.EffectiveGasPrice))
			}
			if !selectedAmount.IsUint64() || !settleFees.IsUint64() {
				t.Fatal("fixture receipt exceeds declared units")
			}
			executionReceipts = append(executionReceipts, map[string]interface{}{
				"tick": boundary.Number.Uint64(), "fill_count": len(receipts), "failed_count": 0,
				"fill_wei": selectedAmount.Uint64(), "failed_wei": 0, "inventory_submitted_wei": 0,
				"inventory_arrived_wei": 0, "settlement_fee_wei": settleFees.Uint64(),
				"queue": len(candidates) - len(receipts), "expired": 0, "used_slots": len(receipts),
			})
			summary["round_receipt"] = executionReceipts[len(executionReceipts)-1]
		}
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
