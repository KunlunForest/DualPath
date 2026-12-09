//go:build integration

package main

import (
	"context"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
)

func TestDefenseGasBurningRecipientCannotExceedReservation(t *testing.T) {
	x, _, _ := learningAgentFixture(t)
	f, d := x.f, x.d
	ctx := context.Background()
	a, code := d.destinationArtifact("GasBurningRecipient")
	address, deployed, bound, err := bind.DeployContract(d.opts(0, nil), a, code, d.backend.Client())
	if err != nil {
		t.Fatal(err)
	}
	deployment := d.mined(deployed)
	receiver := &evmContract{address, a, bound}
	created := f.tx(f.book, 0, big.NewInt(100_000_000_000_000_000), "createOrderETH", big.NewInt(31339), common.BytesToHash(address.Bytes()), f.deadline(), big.NewInt(990002))
	id, order := f.orderLocked(created)
	vaultAddress := common.HexToAddress(x.solver.cfg.Contracts.FillVaults[31339])
	vaultABI, _ := d.destinationArtifact("FillVault")
	vault := &evmContract{vaultAddress, vaultABI, bind.NewBoundContract(vaultAddress, vaultABI, d.backend.Client(), d.backend.Client(), d.backend.Client())}
	terms := committedFillTerms(1337, f.book.address, order.Terms)
	payload, err := vaultABI.Pack("fillCommittedETH", id, terms, created.TxHash)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.backend.Client().CallContract(ctx, ethereum.CallMsg{From: f.address(7), To: &vaultAddress, Value: order.Terms.Amount, Data: payload, Gas: 80000}, nil)
	if err != nil {
		t.Fatalf("initial capped preflight failed: %v", err)
	}
	flip := d.tx(receiver, 0, nil, "setBurning", true)
	before, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	opts := d.opts(7, order.Terms.Amount)
	reserved := big.NewInt(80_000_000_000_000)
	if err := applyDefenseGasBudget(opts, 80000, big.NewInt(1_000_000_000), big.NewInt(100_000_000), reserved); err != nil {
		t.Fatal(err)
	}
	tx, err := vault.bound.Transact(opts, "fillCommittedETH", id, terms, created.TxHash)
	if err != nil {
		t.Fatal(err)
	}
	d.backend.Commit()
	failed, err := d.backend.Client().TransactionReceipt(ctx, tx.Hash())
	if err != nil || failed.Status != 0 {
		t.Fatalf("expected capped mined failure: %v %+v", err, failed)
	}
	after, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	paid := new(big.Int).Mul(new(big.Int).SetUint64(failed.GasUsed), failed.EffectiveGasPrice)
	if paid.Cmp(reserved) > 0 || failed.GasUsed > 80000 || tx.GasFeeCap().Cmp(big.NewInt(1_000_000_000)) != 0 || new(big.Int).Sub(before, after).Cmp(paid) != 0 {
		t.Fatal("execution exceeded its gas reservation or lost principal")
	}
	if d.call(vault, "filledOrders", id)[0].(bool) || f.call(f.book, "isSpent", id)[0].(bool) {
		t.Fatal("failed execution consumed replay or escrow state")
	}
	reset := d.tx(receiver, 0, nil, "setBurning", false)
	// A fresh attempt needs a fresh reservation even after a failed execution.
	retryOpts := d.opts(7, order.Terms.Amount)
	if err = applyDefenseGasBudget(retryOpts, 80000, big.NewInt(1_000_000_000), big.NewInt(100_000_000), reserved); err != nil {
		t.Fatal(err)
	}
	retry, err := vault.bound.Transact(retryOpts, "fillCommittedETH", id, terms, created.TxHash)
	if err != nil {
		t.Fatal(err)
	}
	success := d.mined(retry)
	report := map[string]interface{}{"status": "verified", "preflight_succeeded": true, "mined_fill_reverted": true, "gas_limit": 80000, "max_fee_per_gas_wei": "1000000000", "reserved_gas_wei": reserved.String(), "actual_failed_gas": failed.GasUsed, "actual_failed_cost_wei": paid.String(), "recipient_deployment_gas": deployment.GasUsed, "paid_toggle_cycle_gas": flip.GasUsed + reset.GasUsed, "successful_retry_gas": success.GasUsed, "principal_preserved": true, "replay_slot_preserved": true, "failed_tx": tx.Hash().Hex(), "scope": "opt-in bounded defense executor; existing production solver not silently modified"}
	raw, _ := json.MarshalIndent(report, "", "  ")
	t.Log(string(raw))
	if path := os.Getenv("DUALPATH_DEFENSE_GAS_BURN_OUTPUT"); path != "" {
		if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
