//go:build integration

package main

import (
	"context"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
)

func TestDefenseGasCapMustAccommodateHonestRecipientWork(t *testing.T) {
	x, _, _ := learningAgentFixture(t)
	f, d := x.f, x.d
	ctx := context.Background()
	a, code := d.destinationArtifact("RecordingRecipient")
	receiver, deployed, bound, err := bind.DeployContract(d.opts(0, nil), a, code, d.backend.Client())
	if err != nil {
		t.Fatal(err)
	}
	d.mined(deployed)
	created := f.tx(f.book, 0, big.NewInt(100_000_000_000_000_000), "createOrderETH", big.NewInt(31339), common.BytesToHash(receiver.Bytes()), f.deadline(), big.NewInt(990003))
	id, order := f.orderLocked(created)
	va := common.HexToAddress(x.solver.cfg.Contracts.FillVaults[31339])
	abi, _ := d.destinationArtifact("FillVault")
	vault := bind.NewBoundContract(va, abi, d.backend.Client(), d.backend.Client(), d.backend.Client())
	terms := committedFillTerms(1337, f.book.address, order.Terms)
	low := d.opts(7, order.Terms.Amount)
	if err = applyDefenseGasBudget(low, 80000, big.NewInt(1_000_000_000), big.NewInt(100_000_000), big.NewInt(80_000_000_000_000)); err != nil {
		t.Fatal(err)
	}
	failedTx, err := vault.Transact(low, "fillCommittedETH", id, terms, created.TxHash)
	if err != nil {
		t.Fatal(err)
	}
	d.backend.Commit()
	failed, err := d.backend.Client().TransactionReceipt(ctx, failedTx.Hash())
	if err != nil || failed.Status != 0 {
		t.Fatalf("80k should be insufficient for this legitimate receiver: %v", err)
	}
	if d.call(&evmContract{receiver, a, bound}, "received")[0].(*big.Int).Sign() != 0 {
		t.Fatal("failed call retained partial receiver state")
	}
	high := d.opts(7, order.Terms.Amount)
	if err = applyDefenseGasBudget(high, 200000, big.NewInt(1_000_000_000), big.NewInt(100_000_000), big.NewInt(200_000_000_000_000)); err != nil {
		t.Fatal(err)
	}
	goodTx, err := vault.Transact(high, "fillCommittedETH", id, terms, created.TxHash)
	if err != nil {
		t.Fatal(err)
	}
	good := d.mined(goodTx)
	if d.call(&evmContract{receiver, a, bound}, "received")[0].(*big.Int).Cmp(order.Terms.Amount) != 0 {
		t.Fatal("legitimate receiver was not fully paid")
	}
	report := map[string]interface{}{"status": "verified", "recipient_intent": "benign storage-recording receiver", "low_gas_limit": 80000, "low_limit_failed_gas": failed.GasUsed, "reserved_retry_gas_limit": 200000, "successful_fill_gas": good.GasUsed, "exact_principal_received": true, "conclusion": "A fixed 80k envelope is not a universal normal-recipient service guarantee. A higher trusted per-order envelope is supported only with a matching reservation and fee assessment.", "scope": "post-freeze local negative control; primary replay assumes accepting fixed-cost background recipients"}
	raw, _ := json.MarshalIndent(report, "", "  ")
	t.Log(string(raw))
	if path := os.Getenv("DUALPATH_DEFENSE_HONEST_RECIPIENT_OUTPUT"); path != "" {
		if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
