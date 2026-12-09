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

// This supplementary execution test leaves the frozen economic experiments
// untouched. It connects two real model decisions through an actual inventory
// receipt, and separately settles the provider and customer orders.
func TestDefenseUnifiedInventoryReceiptReplanningAndSettlement(t *testing.T) {
	defenseUnifiedInventoryCycle(t, false)
}

func TestDefenseUnifiedInventoryCyclePhysicalWalletBudgets(t *testing.T) {
	defenseUnifiedInventoryCycle(t, true)
}

func defenseUnifiedInventoryCycle(t *testing.T, physicalBudgets bool) {
	model, python := os.Getenv("DUALPATH_DEFENSE_MODEL"), os.Getenv("DUALPATH_DEFENSE_PYTHON")
	parameters := os.Getenv("DUALPATH_DEFENSE_PARAMETERS")
	if model == "" || python == "" || parameters == "" {
		t.Skip("set final model, Python and frozen selected controller parameters")
	}
	x, sourceURL, destinationURL := learningAgentFixture(t)
	f, d := x.f, x.d
	ctx := context.Background()
	maxFee, tip := big.NewInt(1_000_000_000), big.NewInt(100_000_000)
	bounded := func(chain *committeeEVM, contract *evmContract, payer int, value *big.Int, gas uint64, method string, args ...interface{}) *types.Receipt {
		opts := chain.opts(payer, value)
		reserve := new(big.Int).Mul(new(big.Int).SetUint64(gas), maxFee)
		if err := applyDefenseGasBudget(opts, gas, maxFee, tip, reserve); err != nil {
			t.Fatal(err)
		}
		tx, err := contract.bound.Transact(opts, method, args...)
		if err != nil {
			t.Fatal(err)
		}
		receipt := chain.mined(tx)
		paid := new(big.Int).Mul(new(big.Int).SetUint64(receipt.GasUsed), receipt.EffectiveGasPrice)
		if receipt.GasUsed > gas || paid.Cmp(reserve) > 0 || tx.GasFeeCap().Cmp(maxFee) != 0 {
			t.Fatal("actual signed transaction exceeded its trusted envelope")
		}
		return receipt
	}
	fee := big.NewInt(5_000_000_000_000_000)
	f.tx(f.book, 0, nil, "updateFeeParams", big.NewInt(0), big.NewInt(0), big.NewInt(0), fee)
	created := bounded(f, f.book, 0, big.NewInt(205_000_000_000_000_000), 150000, "createOrderETH", big.NewInt(31339), common.BytesToHash(f.address(9).Bytes()), f.deadline(), big.NewInt(985001))
	id, order := f.orderLocked(created)
	f.backend.Commit()
	f.backend.Commit()
	var setupSweepGas uint64
	if physicalBudgets {
		// Keep the registered solver identities, but move all surplus native
		// cash into a distinct test treasury BEFORE the experiment. The planner
		// and its signed transactions cannot spend a hidden large wallet reserve.
		limitWallet := func(chain *committeeEVM, payer int, allowed *big.Int) {
			before, err := chain.backend.Client().BalanceAt(ctx, chain.address(payer), nil)
			if err != nil {
				t.Fatal(err)
			}
			ceiling := new(big.Int).Mul(big.NewInt(21000), maxFee)
			value := new(big.Int).Sub(new(big.Int).Sub(before, allowed), ceiling)
			if value.Sign() <= 0 {
				t.Fatal("test initialization cannot establish the physical operating budget")
			}
			opts := chain.opts(payer, value)
			// tip == fee cap makes the effective fee exactly this fixed cap.
			if err := applyDefenseGasBudget(opts, 21000, maxFee, maxFee, ceiling); err != nil {
				t.Fatal(err)
			}
			treasury := bind.NewBoundContract(chain.address(10), f.book.abi, chain.backend.Client(), chain.backend.Client(), chain.backend.Client())
			tx, err := treasury.RawTransact(opts, nil)
			if err != nil {
				t.Fatal(err)
			}
			receipt := chain.mined(tx)
			setupSweepGas += receipt.GasUsed
			after, err := chain.backend.Client().BalanceAt(ctx, chain.address(payer), nil)
			if err != nil || after.Cmp(allowed) != 0 {
				t.Fatal("actual wallet balance differs from declared operating budget")
			}
		}
		limitWallet(f, 7, big.NewInt(800_000_000_000_000_000))
		limitWallet(d, 7, big.NewInt(30_000_000_000_000_000))
		limitWallet(f, 8, big.NewInt(1_000_000_000_000_000))
		limitWallet(d, 8, big.NewInt(700_000_000_000_000_000))
	}
	startSource, _ := f.backend.Client().BalanceAt(ctx, f.address(7), nil)
	startDestination, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	startProviderSource, _ := f.backend.Client().BalanceAt(ctx, f.address(8), nil)
	startProviderDestination, _ := d.backend.Client().BalanceAt(ctx, f.address(8), nil)
	reserves := map[string]string{
		"1337":  new(big.Int).Sub(startSource, big.NewInt(800_000_000_000_000_000)).String(),
		"31339": new(big.Int).Sub(startDestination, big.NewInt(30_000_000_000_000_000)).String(),
	}
	providerSourceReserve := new(big.Int).Sub(startProviderSource, big.NewInt(1_000_000_000_000_000))
	providerDestinationReserve := new(big.Int).Sub(startProviderDestination, big.NewInt(700_000_000_000_000_000))
	policy := map[string]interface{}{"version": 1, "solver": strings.ToLower(f.address(7).Hex()), "source_chain_id": 1337, "supported_destination_chains": []int{31339},
		"max_order_wei": "500000000000000000", "max_inflight_wei": "500000000000000000", "min_profit_wei": "0", "min_confirmations": 2,
		"native_reserve_wei": reserves, "max_snapshot_age_seconds": 30, "max_batch_wait_blocks": 3, "max_batch_orders": 8}
	birth, _ := f.backend.Client().HeaderByNumber(ctx, created.BlockNumber)
	history := []map[string]interface{}{{"timestamp": birth.Time, "destination_chain": 31339,
		"actor": strings.ToLower(order.Terms.User.Hex()), "amount_wei": order.Terms.Amount.String(), "order_id": id.Hex()}}
	requests, plans := []json.RawMessage{}, []json.RawMessage{}
	type proposal struct {
		Accepted []struct {
			Kind   string `json:"kind"`
			ID     string `json:"order_id"`
			Amount string `json:"amount_wei"`
		} `json:"accepted_proposals"`
		Transfers []struct {
			Origin      uint64 `json:"origin_chain_id"`
			Destination uint64 `json:"destination_chain_id"`
			Amount      string `json:"amount_wei"`
		} `json:"proposed_inventory_transfers"`
		ModelHash string `json:"model_sha256"`
	}
	invoke := func(sequence int) proposal {
		head, _ := f.backend.Client().HeaderByNumber(ctx, nil)
		source, _ := f.backend.Client().BalanceAt(ctx, f.address(7), nil)
		destination, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
		orders := []map[string]interface{}{{"order_id": id.Hex(), "epoch": order.Epoch.Uint64(), "status": "PENDING", "assigned_solver": nil,
			"destination_chain": 31339, "recipient": strings.ToLower(f.address(9).Hex()), "amount_wei": order.Terms.Amount.String(),
			"fee_wei": order.Terms.Fee.String(), "timeout": order.Terms.Deadline.Int64(), "source_block": created.BlockNumber.Uint64(),
			"source_canonical": true, "source_finalized": false, "destination_canonical": false, "destination_finalized": false,
			"fill_gas": 300000, "settle_gas": 400000, "estimated_settlement_blocks": 64, "eligible_source_block": nil, "single_certificate_observed": false}}
		snapshot := map[string]interface{}{"version": 1, "sequence": sequence, "observed_at": time.Now().Unix(), "source_head": head.Number.Uint64(), "source_head_hash": head.Hash().Hex(),
			"solver": strings.ToLower(f.address(7).Hex()), "source_chain_id": 1337, "portfolio_complete": true, "inflight_wei": "0", "orders": orders, "batch_certificates": []interface{}{},
			"chains": []map[string]interface{}{{"chain_id": 1337, "healthy": true, "native_asset": "ETH", "free_native_wei": source.String(), "gas_price_wei": "1000000000"},
				{"chain_id": 31339, "healthy": true, "native_asset": "ETH", "free_native_wei": destination.String(), "gas_price_wei": "1000000000"}}}
		request := map[string]interface{}{"snapshot": snapshot, "operator_policy": policy, "context": map[string]interface{}{
			"block_seconds": 1, "flow_observed_at": head.Time, "flow_events": history}}
		input, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(python, "-m", "agent_solver.defense.propose", "--model", model, "--config", parameters)
		command.Dir = filepath.Join("..", "solver")
		command.Stdin = bytes.NewReader(input)
		raw, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("planner decision %d: %v %s", sequence, err, raw)
		}
		var plan proposal
		if err = json.Unmarshal(raw, &plan); err != nil {
			t.Fatal(err)
		}
		requests = append(requests, json.RawMessage(input))
		plans = append(plans, json.RawMessage(raw))
		return plan
	}
	first := invoke(1)
	if len(first.Accepted) != 0 || len(first.Transfers) != 1 || first.Transfers[0].Origin != 1337 || first.Transfers[0].Destination != 31339 {
		t.Fatal("first decision must request funded inventory without spending an unreceived transfer")
	}
	amount, ok := new(big.Int).SetString(first.Transfers[0].Amount, 10)
	if !ok || amount.Sign() <= 0 || amount.Cmp(big.NewInt(500_000_000_000_000_000)) > 0 {
		t.Fatal("inventory exposure outside configured budget")
	}
	gross := new(big.Int).Add(amount, fee)
	// Independent executor checks the actual fee, provider principal and every
	// gas ceiling before accepting the model's inventory suggestion.
	if new(big.Int).Add(gross, big.NewInt(150_000_000_000_000)).Cmp(big.NewInt(800_000_000_000_000_000)) > 0 ||
		new(big.Int).Add(amount, big.NewInt(300_000_000_000_000)).Cmp(big.NewInt(700_000_000_000_000_000)) > 0 {
		t.Fatal("inventory transfer is not funded on both sides")
	}
	inventoryCreated := bounded(f, f.book, 7, gross, 150000, "createOrderETH", big.NewInt(31339), common.BytesToHash(f.address(7).Bytes()), f.deadline(), big.NewInt(985002))
	inventoryID, inventoryOrder := f.orderLocked(inventoryCreated)
	beforeReceived, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	if beforeReceived.Cmp(startDestination) != 0 {
		t.Fatal("escrow was mistaken for destination cash")
	}
	vaultAddress := common.HexToAddress(x.solver.cfg.Contracts.FillVaults[31339])
	vaultABI, _ := d.destinationArtifact("FillVault")
	vault := &evmContract{vaultAddress, vaultABI, bind.NewBoundContract(vaultAddress, vaultABI, d.backend.Client(), d.backend.Client(), d.backend.Client())}
	inventoryPaid := bounded(d, vault, 8, amount, 300000, "fillCommittedETH", inventoryID, committedFillTerms(1337, f.book.address, inventoryOrder.Terms), inventoryCreated.TxHash)
	afterReceived, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	if new(big.Int).Sub(afterReceived, beforeReceived).Cmp(amount) != 0 {
		t.Fatal("funded inventory receipt did not produce exact cash")
	}
	defenseObservePaidOrder(t, x, inventoryID, inventoryOrder, inventoryCreated, inventoryPaid, vault, 8)
	if err := x.solver.validator.checkSettlementFinality(inventoryID.Hex()); err == nil {
		t.Fatal("provider reimbursement was authorized before finality")
	}
	inventoryBirth, _ := f.backend.Client().HeaderByNumber(ctx, inventoryCreated.BlockNumber)
	history = append(history, map[string]interface{}{"timestamp": inventoryBirth.Time, "destination_chain": 31339,
		"actor": strings.ToLower(inventoryOrder.Terms.User.Hex()), "amount_wei": amount.String(), "order_id": inventoryID.Hex()})
	second := invoke(2)
	if second.ModelHash != first.ModelHash || len(second.Accepted) != 1 || second.Accepted[0].Kind != "claim" || second.Accepted[0].ID != id.Hex() || second.Accepted[0].Amount != order.Terms.Amount.String() {
		t.Fatal("second model decision did not admit the waiting customer from received inventory")
	}
	// Other new inventory suggestions are recorded but not committed in this
	// bounded demonstration. They cannot silently debit any wallet.
	customerPaid := bounded(d, vault, 7, order.Terms.Amount, 300000, "fillCommittedETH", id, committedFillTerms(1337, f.book.address, order.Terms), created.TxHash)
	defenseObservePaidOrder(t, x, id, order, created, customerPaid, vault, 7)
	if err := x.solver.validator.checkSettlementFinality(id.Hex()); err == nil {
		t.Fatal("customer reimbursement was authorized before finality")
	}
	x.ids = []string{inventoryID.Hex(), id.Hex()}
	x.finalize(t)
	settle := func(orderID common.Hash, beneficiary int) *types.Receipt {
		statement, terms, err := x.solver.validator.settlementStatement(orderID.Hex())
		if err != nil {
			t.Fatal(err)
		}
		if terms.Beneficiary != f.address(beneficiary) {
			t.Fatal("reimbursement beneficiary changed")
		}
		return bounded(f, f.book, beneficiary, nil, 400000, "settleOrder", orderID, terms,
			f.encode(f.proof(statement, terms, 1, 0, 1, 2, 3, 4)))
	}
	inventorySettled := settle(inventoryID, 8)
	customerSettled := settle(id, 7)
	gasCost := func(receipts ...*types.Receipt) *big.Int {
		result := new(big.Int)
		for _, receipt := range receipts {
			result.Add(result, new(big.Int).Mul(new(big.Int).SetUint64(receipt.GasUsed), receipt.EffectiveGasPrice))
		}
		return result
	}
	endSource, _ := f.backend.Client().BalanceAt(ctx, f.address(7), nil)
	endDestination, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	endProviderSource, _ := f.backend.Client().BalanceAt(ctx, f.address(8), nil)
	endProviderDestination, _ := d.backend.Client().BalanceAt(ctx, f.address(8), nil)
	mainChange := new(big.Int).Sub(new(big.Int).Add(endSource, endDestination), new(big.Int).Add(startSource, startDestination))
	providerChange := new(big.Int).Sub(new(big.Int).Add(endProviderSource, endProviderDestination), new(big.Int).Add(startProviderSource, startProviderDestination))
	mainExpected := new(big.Int).Sub(new(big.Int).Sub(order.Terms.Fee, fee), gasCost(inventoryCreated, customerPaid, customerSettled))
	providerExpected := new(big.Int).Sub(fee, gasCost(inventoryPaid, inventorySettled))
	if mainChange.Cmp(mainExpected) != 0 || providerChange.Cmp(providerExpected) != 0 {
		t.Fatal("cross-wallet principal/fee/gas conservation failed")
	}
	sourceReserve, _ := new(big.Int).SetString(reserves["1337"], 10)
	destinationReserve, _ := new(big.Int).SetString(reserves["31339"], 10)
	if endSource.Cmp(sourceReserve) < 0 || endDestination.Cmp(destinationReserve) < 0 || endProviderSource.Cmp(providerSourceReserve) < 0 || endProviderDestination.Cmp(providerDestinationReserve) < 0 {
		t.Fatal("trusted participant reserve violated")
	}
	if !f.call(f.book, "isSpent", inventoryID)[0].(bool) || !f.call(f.book, "isSpent", id)[0].(bool) {
		t.Fatal("both settled intents must retain permanent replay protection")
	}
	report := map[string]interface{}{"status": "verified", "model_sha256": first.ModelHash,
		"selected_parameters_file": parameters, "source_rpc": sourceURL, "destination_rpc": destinationURL,
		"real_model_decisions": 2, "no_fill_before_inventory_receipt": true, "admitted_after_receipt": true,
		"inventory_principal_wei": amount.String(), "customer_principal_wei": order.Terms.Amount.String(),
		"inventory_fee_wei": fee.String(), "customer_fee_wei": order.Terms.Fee.String(),
		"main_operating_budget_source_wei": "800000000000000000", "main_operating_budget_destination_wei": "30000000000000000",
		"provider_operating_budget_source_wei": "1000000000000000", "provider_operating_budget_destination_wei": "700000000000000000",
		"inventory_create_gas": inventoryCreated.GasUsed, "inventory_fill_gas": inventoryPaid.GasUsed, "inventory_settle_gas": inventorySettled.GasUsed,
		"customer_create_gas": created.GasUsed, "customer_fill_gas": customerPaid.GasUsed, "customer_settle_gas": customerSettled.GasUsed,
		"total_observed_gas":               created.GasUsed + inventoryCreated.GasUsed + inventoryPaid.GasUsed + customerPaid.GasUsed + inventorySettled.GasUsed + customerSettled.GasUsed,
		"main_combined_balance_change_wei": mainChange.String(), "provider_combined_balance_change_wei": providerChange.String(),
		"integer_principal_fee_gas_conservation": true, "all_execution_gas_envelopes_capped": true,
		"source_and_destination_finality_required": true, "both_replay_slots_spent": true,
		"no_capital_injection": true, "main_fees_net_to_zero_before_gas_in_this_fixture": true,
		"physical_wallet_balances_equal_operating_budgets": physicalBudgets, "initialization_sweep_gas_separate": setupSweepGas,
		"inventory_create_tx": inventoryCreated.TxHash.Hex(), "inventory_fill_tx": inventoryPaid.TxHash.Hex(), "inventory_settle_tx": inventorySettled.TxHash.Hex(),
		"customer_create_tx": created.TxHash.Hex(), "customer_fill_tx": customerPaid.TxHash.Hex(), "customer_settle_tx": customerSettled.TxHash.Hex(),
		"scope": "Supplementary local dual-chain execution using the same final model and selected controller parameters. Physical wallet initialization is indicated explicitly. Protocol staking and initialization are separate from operating inventory. BLS certificates use five test-validator shares after actual finality checks. Not a public-chain service or a profitability claim. Further second-stage inventory suggestions are not executed."}
	if output := os.Getenv("DUALPATH_DEFENSE_UNIFIED_OUTPUT"); output != "" {
		if err := os.MkdirAll(output, 0755); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]interface{}{"verification.json": report, "requests.json": requests, "plans.json": plans} {
			raw, err := json.MarshalIndent(value, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(output, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	raw, _ := json.Marshal(report)
	t.Log(string(raw))
}
