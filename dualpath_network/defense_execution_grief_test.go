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

// The protocol rejects an unsuccessful fill correctly. A paid state transition
// between eth_call and inclusion can nevertheless consume the solver's gas.
func TestDefensePaidRecipientStateRace(t *testing.T) {
	x, _, _ := learningAgentFixture(t)
	f, d := x.f, x.d
	ctx := context.Background()
	receiverABI, receiverCode := d.destinationArtifact("ToggleRecipient")
	receiver, deployTx, bound, err := bind.DeployContract(d.opts(0, nil), receiverABI, receiverCode, d.backend.Client())
	if err != nil {
		t.Fatal(err)
	}
	d.mined(deployTx)
	recipient := &evmContract{receiver, receiverABI, bound}
	// A real source-chain escrow, with the unchanged committed destination terms.
	created := f.tx(f.book, 0, big.NewInt(100_000_000_000_000_000), "createOrderETH", big.NewInt(31339), common.BytesToHash(receiver.Bytes()), f.deadline(), big.NewInt(990001))
	id, order := f.orderLocked(created)
	vaultAddress := common.HexToAddress(x.solver.cfg.Contracts.FillVaults[31339])
	vaultABI, _ := d.destinationArtifact("FillVault")
	vault := &evmContract{vaultAddress, vaultABI, bind.NewBoundContract(vaultAddress, vaultABI, d.backend.Client(), d.backend.Client(), d.backend.Client())}
	terms := committedFillTerms(1337, f.book.address, order.Terms)
	payload, err := vaultABI.Pack("fillCommittedETH", id, terms, created.TxHash)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.backend.Client().CallContract(ctx, ethereum.CallMsg{From: f.address(7), To: &vaultAddress, Value: order.Terms.Amount, Data: payload}, nil)
	if err != nil {
		t.Fatalf("preflight must initially succeed: %v", err)
	}
	if d.call(vault, "filledOrders", id)[0].(bool) {
		t.Fatal("eth_call changed the chain")
	}
	flip := d.tx(recipient, 0, nil, "setRejecting", true)
	before, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	options := d.opts(7, order.Terms.Amount)
	options.GasLimit = 300000 // Deliberately submit after the already successful preflight.
	sent, err := vault.bound.Transact(options, "fillCommittedETH", id, terms, created.TxHash)
	if err != nil {
		t.Fatal(err)
	}
	d.backend.Commit()
	failed, err := d.backend.Client().TransactionReceipt(ctx, sent.Hash())
	if err != nil || failed.Status != 0 {
		t.Fatalf("expected a mined revert: %v %+v", err, failed)
	}
	after, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	fee := new(big.Int).Mul(new(big.Int).SetUint64(failed.GasUsed), failed.EffectiveGasPrice)
	if new(big.Int).Sub(before, after).Cmp(fee) != 0 {
		t.Fatal("unexpected solver principal loss")
	}
	if d.call(vault, "filledOrders", id)[0].(bool) || f.call(f.book, "isSpent", id)[0].(bool) {
		t.Fatal("failed call consumed protocol state")
	}
	reset := d.tx(recipient, 0, nil, "setRejecting", false)
	succeeded := d.tx(vault, 7, order.Terms.Amount, "fillCommittedETH", id, terms, created.TxHash)
	balance, _ := d.backend.Client().BalanceAt(ctx, receiver, nil)
	if balance.Cmp(order.Terms.Amount) != 0 || !d.call(vault, "filledOrders", id)[0].(bool) {
		t.Fatal("valid retry did not pay exactly once")
	}
	report := map[string]interface{}{"status": "verified", "preflight_succeeded": true, "mined_fill_reverted": true,
		"source_escrow_created": true, "failed_fill_gas": failed.GasUsed, "toggle_on_gas": flip.GasUsed, "toggle_off_gas": reset.GasUsed,
		"paid_toggle_cycle_gas": flip.GasUsed + reset.GasUsed, "successful_contract_recipient_fill_gas": succeeded.GasUsed,
		"create_gas": created.GasUsed, "failed_fill_tx": sent.Hash().Hex(), "toggle_tx": flip.TxHash.Hex(),
		"principal_preserved_on_failure": true, "replay_slot_preserved_on_failure": true, "scope": "explicit public-mempool ordering test; does not measure attack prevalence or builder inclusion probability"}
	raw, _ := json.MarshalIndent(report, "", "  ")
	t.Log(string(raw))
	if path := os.Getenv("DUALPATH_DEFENSE_RACE_OUTPUT"); path != "" {
		if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
