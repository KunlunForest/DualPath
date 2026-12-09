//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

func defenseObservePaidOrder(t *testing.T, x *batchNodeFixture, id common.Hash, o orderContext, create, fill *types.Receipt, vault *evmContract, payer int) {
	t.Helper()
	f, d := x.f, x.d
	ctx := context.Background()
	record, err := ParseFillTxHash(vault.abi, vault.address, fill, id)
	if err != nil {
		t.Fatal(err)
	}
	var lockLog, fillLog *types.Log
	for _, l := range create.Logs {
		if l.Address == f.book.address && l.Topics[0] == f.book.abi.Events["OrderLocked"].ID {
			lockLog = l
		}
	}
	for _, l := range fill.Logs {
		if l.Address == vault.address {
			fillLog = l
		}
	}
	if lockLog == nil || fillLog == nil {
		t.Fatal("missing actual source/fill events")
	}
	sh, _ := f.backend.Client().HeaderByNumber(ctx, create.BlockNumber)
	dh, _ := d.backend.Client().HeaderByNumber(ctx, fill.BlockNumber)
	order := &StoredOrder{OrderID: id.Hex(), User: o.Terms.User.Hex(), Token: o.Terms.Token.Hex(), Amount: o.Terms.Amount.String(), Fee: o.Terms.Fee.String(), DestinationChain: 31339,
		Recipient: common.Hash(o.Terms.Recipient).Hex(), Solver: f.address(payer).Hex(), Status: StatusFilled, SourceTxHash: create.TxHash.Hex(), SourceBlock: create.BlockNumber.Uint64(), Timeout: o.Terms.Deadline.Int64(), Salt: o.Terms.Salt.String(), Epoch: o.Epoch.Uint64()}
	lock := &StoredLock{OrderID: order.OrderID, User: order.User, Token: order.Token, Amount: order.Amount, Fee: order.Fee, DestinationChain: 31339, Recipient: order.Recipient, SourceTxHash: order.SourceTxHash, SourceBlock: order.SourceBlock, Deadline: order.Timeout, Salt: order.Salt, Epoch: order.Epoch}
	paid := &StoredFill{OrderID: id.Hex(), Solver: order.Solver, Token: order.Token, Amount: order.Amount, Recipient: common.BytesToAddress(o.Terms.Recipient[12:]).Hex(), SourceChainID: 1337, FillTxHash: common.Hash(record).Hex(), FillBlock: fill.BlockNumber.Uint64(), FillTx: fill.TxHash.Hex()}
	for _, validator := range x.validators {
		if err = validator.store.commitObservedBlock(1337, sh, []observedEvent{{Log: *lockLog, Kind: "lock", OrderID: id.Hex(), Order: order, Lock: lock}}); err != nil {
			t.Fatal(err)
		}
		if err = validator.store.commitObservedBlock(31339, dh, []observedEvent{{Log: *fillLog, Kind: "fill", OrderID: id.Hex(), Fill: paid}}); err != nil {
			t.Fatal(err)
		}
		if err = validator.store.UpdateStatus(id.Hex(), StatusFilled, map[string]interface{}{"fillTxHash": common.Hash(record).Hex()}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDefenseAgentFundedRebalance(t *testing.T) {
	verifyFundedRebalance(t, false, false)
}

func TestTransferDoseFundedRebalance(t *testing.T) {
	verifyFundedRebalance(t, true, false)
}

func TestTransferDoseDeclinesCostlyRepair(t *testing.T) {
	verifyFundedRebalance(t, true, true)
}

func verifyFundedRebalance(t *testing.T, useDose, costly bool) {
	t.Helper()
	model, python := os.Getenv("DUALPATH_DEFENSE_MODEL"), os.Getenv("DUALPATH_DEFENSE_PYTHON")
	module := "agent_solver.defense.propose"
	if useDose {
		model = os.Getenv("DUALPATH_DOSE_BUNDLE")
		module = "agent_solver.defense_next.local_transfer_dose"
	}
	if model == "" || python == "" {
		t.Skip("set exported pretrained model and isolated Python")
	}
	x, sourceURL, destinationURL := learningAgentFixture(t)
	f, d := x.f, x.d
	ctx := context.Background()
	fee := big.NewInt(5_000_000_000_000_000)
	initialDestination := big.NewInt(30_000_000_000_000_000)
	if useDose && !costly {
		fee = big.NewInt(1_200_000_000_000_000)
		initialDestination = big.NewInt(120_000_000_000_000_000)
	}
	f.tx(f.book, 0, nil, "updateFeeParams", big.NewInt(0), big.NewInt(0), big.NewInt(0), fee)
	demandReceipt := f.tx(f.book, 0, new(big.Int).Add(big.NewInt(200_000_000_000_000_000), fee), "createOrderETH", big.NewInt(31339), common.BytesToHash(f.address(9).Bytes()), f.deadline(), big.NewInt(980001))
	demandID, demand := f.orderLocked(demandReceipt)
	f.backend.Commit()
	f.backend.Commit()
	head, _ := f.backend.Client().HeaderByNumber(ctx, nil)
	birth, _ := f.backend.Client().HeaderByNumber(ctx, demandReceipt.BlockNumber)
	mainSource, _ := f.backend.Client().BalanceAt(ctx, f.address(7), nil)
	mainDestination, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	sourceReserve := new(big.Int).Sub(mainSource, big.NewInt(800_000_000_000_000_000))
	destinationReserve := new(big.Int).Sub(mainDestination, initialDestination)
	providerDestination, _ := d.backend.Client().BalanceAt(ctx, f.address(8), nil)
	providerReserve := new(big.Int).Sub(providerDestination, big.NewInt(700_000_000_000_000_000))
	providerSource, _ := f.backend.Client().BalanceAt(ctx, f.address(8), nil)
	policy := map[string]interface{}{"version": 1, "solver": strings.ToLower(f.address(7).Hex()), "source_chain_id": 1337, "supported_destination_chains": []int{31339},
		"max_order_wei": "500000000000000000", "max_inflight_wei": "500000000000000000", "min_profit_wei": "0", "min_confirmations": 2,
		"native_reserve_wei": map[string]string{"1337": sourceReserve.String(), "31339": destinationReserve.String()}, "max_snapshot_age_seconds": 30, "max_batch_wait_blocks": 3, "max_batch_orders": 8}
	orders := []map[string]interface{}{{"order_id": demandID.Hex(), "epoch": demand.Epoch.Uint64(), "status": "PENDING", "assigned_solver": nil, "destination_chain": 31339,
		"recipient": strings.ToLower(f.address(9).Hex()), "amount_wei": demand.Terms.Amount.String(), "fee_wei": demand.Terms.Fee.String(), "timeout": demand.Terms.Deadline.Int64(),
		"source_block": demandReceipt.BlockNumber.Uint64(), "source_canonical": true, "source_finalized": false, "destination_canonical": false, "destination_finalized": false,
		"fill_gas": 300000, "settle_gas": 400000, "estimated_settlement_blocks": 64, "eligible_source_block": nil, "single_certificate_observed": false}}
	snapshot := map[string]interface{}{"version": 1, "sequence": 1, "observed_at": time.Now().Unix(), "source_head": head.Number.Uint64(), "source_head_hash": head.Hash().Hex(),
		"solver": strings.ToLower(f.address(7).Hex()), "source_chain_id": 1337, "portfolio_complete": true, "inflight_wei": "0", "orders": orders, "batch_certificates": []interface{}{},
		"chains": []map[string]interface{}{{"chain_id": 1337, "healthy": true, "native_asset": "ETH", "free_native_wei": mainSource.String(), "gas_price_wei": "1000000000"},
			{"chain_id": 31339, "healthy": true, "native_asset": "ETH", "free_native_wei": mainDestination.String(), "gas_price_wei": "1000000000"}}}
	request := map[string]interface{}{"snapshot": snapshot, "operator_policy": policy, "context": map[string]interface{}{"block_seconds": 1, "flow_observed_at": head.Time,
		"flow_events": []map[string]interface{}{{"timestamp": birth.Time, "destination_chain": 31339, "actor": strings.ToLower(demand.Terms.User.Hex()), "amount_wei": demand.Terms.Amount.String(), "order_id": demandID.Hex()}}}}
	if useDose {
		// Real local inventory available after reserve and a bounded provider fill fee.
		request["inventory_quote"] = map[string]interface{}{
			"source_head_hash": head.Hash().Hex(), "origin_chain_id": 1337, "destination_chain_id": 31339,
			"destination_balance_wei": providerDestination.String(),
			"destination_reserve_wei": new(big.Int).Add(providerReserve, big.NewInt(500_000_000_000_000)).String(),
			"fee_with_gas_wei":        new(big.Int).Add(fee, big.NewInt(500_000_000_000_000)).String(),
		}
	}
	input, _ := json.Marshal(request)
	command := exec.Command(python, "-m", module, "--model", model)
	command.Dir = filepath.Join("..", "solver")
	command.Stdin = bytes.NewReader(input)
	raw, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("planner: %v %s", err, raw)
	}
	var plan struct {
		Accepted  []interface{} `json:"accepted_proposals"`
		Transfers []struct {
			Origin      uint64 `json:"origin_chain_id"`
			Destination uint64 `json:"destination_chain_id"`
			Amount      string `json:"amount_wei"`
		} `json:"proposed_inventory_transfers"`
		ModelHash string            `json:"model_sha256"`
		Decisions []json.RawMessage `json:"decisions"`
	}
	if err = json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	if useDose && len(plan.Decisions) != 1 {
		t.Fatalf("frozen dose policy did not evaluate a funded opportunity: %s", raw)
	}
	if len(plan.Accepted) != 0 {
		t.Fatal("model spent an unreceived inventory transfer")
	}
	if costly {
		if len(plan.Transfers) != 0 {
			t.Fatalf("unsupported repair should retain the incumbent: %s", raw)
		}
		t.Logf("frozen policy retained the no-transfer plan: %s", raw)
		return
	}
	if len(plan.Transfers) != 1 || plan.Transfers[0].Origin != 1337 || plan.Transfers[0].Destination != 31339 {
		t.Fatalf("expected one funded rebalance proposal: %s", raw)
	}
	amount, ok := new(big.Int).SetString(plan.Transfers[0].Amount, 10)
	if !ok || amount.Sign() <= 0 || amount.Cmp(big.NewInt(500_000_000_000_000_000)) > 0 {
		t.Fatal("transfer exposure cap")
	}
	// Governance fixes the service fee for each local fixture. It is
	// paid explicitly; the simulator's service gas proxy is NOT substituted here.
	gross := new(big.Int).Add(amount, fee)
	sourceNeeded := new(big.Int).Add(gross, big.NewInt(500_000_000_000_000))
	if sourceNeeded.Cmp(new(big.Int).Sub(mainSource, sourceReserve)) > 0 {
		t.Fatal("source funding including actual service fee not available")
	}
	rebalanceReceipt := f.tx(f.book, 7, gross, "createOrderETH", big.NewInt(31339), common.BytesToHash(f.address(7).Bytes()), f.deadline(), big.NewInt(980002))
	id, rebalance := f.orderLocked(rebalanceReceipt)
	if rebalance.Terms.Amount.Cmp(amount) != 0 || rebalance.Terms.Fee.Cmp(fee) != 0 {
		t.Fatal("inventory intent terms changed")
	}
	beforeReceipt, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	if beforeReceipt.Cmp(mainDestination) != 0 {
		t.Fatal("source escrow fabricated destination liquidity")
	}
	vaultAddress := common.HexToAddress(x.solver.cfg.Contracts.FillVaults[31339])
	a, _ := d.destinationArtifact("FillVault")
	vault := &evmContract{vaultAddress, a, bind.NewBoundContract(vaultAddress, a, d.backend.Client(), d.backend.Client(), d.backend.Client())}
	paid := d.tx(vault, 8, amount, "fillCommittedETH", id, committedFillTerms(1337, f.book.address, rebalance.Terms), rebalanceReceipt.TxHash)
	afterReceipt, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	if new(big.Int).Sub(afterReceipt, beforeReceipt).Cmp(amount) != 0 {
		t.Fatal("main solver did not receive exact funded inventory")
	}
	defenseObservePaidOrder(t, x, id, rebalance, rebalanceReceipt, paid, vault, 8)
	x.ids = []string{id.Hex()}
	if err = x.solver.validator.checkSettlementFinality(id.Hex()); err == nil {
		t.Fatal("provider reimbursement eligible before dual finality")
	}
	stillUnpaid, _ := f.backend.Client().BalanceAt(ctx, f.address(8), nil)
	if stillUnpaid.Cmp(providerSource) != 0 {
		t.Fatal("provider collected before settlement")
	}
	// Main solver may now serve the waiting customer from RECEIVED cash. It does
	// not wait for the inventory provider's reimbursement, or borrow its escrow.
	customerCost := new(big.Int).Add(demand.Terms.Amount, big.NewInt(300_000_000_000_000))
	if new(big.Int).Sub(afterReceipt, destinationReserve).Cmp(customerCost) < 0 {
		t.Fatal("rebalance failed to include customer execution gas")
	}
	customerFill := d.tx(vault, 7, demand.Terms.Amount, "fillCommittedETH", demandID, committedFillTerms(1337, f.book.address, demand.Terms), demandReceipt.TxHash)
	x.finalize(t)
	statement, terms, err := x.solver.validator.settlementStatement(id.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if terms.Beneficiary != f.address(8) {
		t.Fatal("inventory reimbursement beneficiary was redirected")
	}
	settled := f.tx(f.book, 8, nil, "settleOrder", id, terms, f.encode(f.proof(statement, terms, 1, 0, 1, 2, 3, 4)))
	paidSource, _ := f.backend.Client().BalanceAt(ctx, f.address(8), nil)
	settlementFee := new(big.Int).Mul(new(big.Int).SetUint64(settled.GasUsed), settled.EffectiveGasPrice)
	if new(big.Int).Sub(paidSource, providerSource).Cmp(new(big.Int).Sub(gross, settlementFee)) != 0 {
		t.Fatal("provider reimbursement accounting")
	}
	mainEnd, _ := f.backend.Client().BalanceAt(ctx, f.address(7), nil)
	destEnd, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	providerEnd, _ := d.backend.Client().BalanceAt(ctx, f.address(8), nil)
	if mainEnd.Cmp(sourceReserve) < 0 || destEnd.Cmp(destinationReserve) < 0 || providerEnd.Cmp(providerReserve) < 0 {
		t.Fatal("bounded participant reserve violated")
	}
	report := map[string]interface{}{"status": "verified", "model_sha256": plan.ModelHash, "source_rpc": sourceURL, "destination_rpc": destinationURL,
		"inventory_principal_wei": amount.String(), "inventory_service_fee_wei": fee.String(), "create_gas": rebalanceReceipt.GasUsed, "fill_gas": paid.GasUsed, "settle_gas": settled.GasUsed,
		"inventory_total_gas": rebalanceReceipt.GasUsed + paid.GasUsed + settled.GasUsed, "customer_fill_gas": customerFill.GasUsed, "main_spendable_source_wei": "800000000000000000",
		"main_spendable_destination_wei": initialDestination.String(), "provider_spendable_destination_wei": "700000000000000000", "provider_settlement_gas_budget_separate": true,
		"no_capital_injection": true, "no_spending_before_receipt": true, "provider_dual_finality_gate": true, "bls_signers": 5,
		"inventory_create_tx": rebalanceReceipt.TxHash.Hex(), "inventory_fill_tx": paid.TxHash.Hex(), "inventory_settle_tx": settled.TxHash.Hex(), "customer_fill_tx": customerFill.TxHash.Hex(),
		"scope": "One model-proposed source-to-destination inventory intent, funded by a second local solver and settled with BLS after observed dual finality. Local gas/fee are reported separately from the replay service assumptions."}
	if useDose {
		defenseObservePaidOrder(t, x, demandID, demand, demandReceipt, customerFill, vault, 7)
		x.ids = []string{demandID.Hex()}
		x.finalize(t)
		customerStatement, customerTerms, err := x.solver.validator.settlementStatement(demandID.Hex())
		if err != nil || customerTerms.Beneficiary != f.address(7) {
			t.Fatalf("invalid customer reimbursement: %v", err)
		}
		receipt := f.tx(f.book, 7, nil, "settleOrder", demandID, customerTerms, f.encode(f.proof(customerStatement, customerTerms, 1, 0, 1, 2, 3, 4)))
		report["customer_settle_tx"] = receipt.TxHash.Hex()
		report["customer_settle_gas"] = receipt.GasUsed
		report["dose_decisions"] = plan.Decisions
	}
	if output := os.Getenv("DUALPATH_DEFENSE_REBALANCE_OUTPUT"); output != "" {
		if err = os.MkdirAll(output, 0755); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]interface{}{"verification.json": report, "request.json": request, "plan.json": json.RawMessage(raw)} {
			encoded, _ := json.MarshalIndent(value, "", "  ")
			if err = os.WriteFile(filepath.Join(output, name), encoded, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	encoded, _ := json.Marshal(report)
	t.Log(string(encoded))
}
