//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"math/big"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
)

// Restoring the observation prefix discards a stale branch at the same height.
func TestWarningCanonicalHistory(t *testing.T) {
	f := newGasEVM(t, 2)
	f.backend.Commit()
	h, err := f.backend.Client().HeaderByNumber(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	correct := warningAnchor{Height: h.Number.Uint64(), Time: h.Time, Anchor: h.Hash().Hex(), Goal: "service"}
	orphan := correct
	orphan.Anchor = "removed"
	recovered := canonicalWarningHistory(t, f, []warningAnchor{orphan, correct})
	if len(recovered) != 1 || recovered[0] != correct {
		t.Fatal("recovered a stale warning anchor")
	}
}

type warningAnchor struct {
	Time      uint64 `json:"time"`
	Route     uint64 `json:"route"`
	Goal      string `json:"goal"`
	Height    uint64 `json:"height"`
	Anchor    string `json:"anchor"`
	Model     string `json:"model_sha256"`
	Actor     string `json:"actor,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	Until     uint64 `json:"until,omitempty"`
	LastAlert uint64 `json:"last_alert,omitempty"`
	Profile   string `json:"freeze_sha256,omitempty"`
	Role      string `json:"scope_role,omitempty"`
	Reserve   uint64 `json:"reserve_ppm,omitempty"`
}

func canonicalWarningHistory(t *testing.T, f *committeeEVM, history []warningAnchor) []warningAnchor {
	t.Helper()
	result := []warningAnchor{}
	latest, err := f.backend.Client().HeaderByNumber(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range history {
		if row.Height > latest.Number.Uint64() {
			continue
		}
		header, err := f.backend.Client().HeaderByNumber(context.Background(), new(big.Int).SetUint64(row.Height))
		if err != nil {
			t.Fatal(err)
		}
		if header.Hash().Hex() == row.Anchor && header.Time == row.Time {
			result = append(result, row)
		}
	}
	return result
}

func warningReceipt(id, kind string, chain uint64, r *types.Receipt, recipient string) map[string]interface{} {
	cost := new(big.Int).Mul(new(big.Int).SetUint64(r.GasUsed), r.EffectiveGasPrice)
	return map[string]interface{}{"order_id": id, "kind": kind, "chain_id": chain, "included_height": r.BlockNumber.Uint64(),
		"included_hash": r.BlockHash.Hex(), "tx_hash": r.TxHash.Hex(), "recipient": recipient, "fee_wei": cost.String()}
}

// Re-read canonical inclusion before handing prior receipts to a fresh planner.
func canonicalWarningReceipts(t *testing.T, f, d *committeeEVM, rows []map[string]interface{}) []map[string]interface{} {
	t.Helper()
	ctx := context.Background()
	visible := []map[string]interface{}{}
	for _, row := range rows {
		client := f.backend.Client()
		if row["chain_id"].(uint64) == 31339 {
			client = d.backend.Client()
		}
		receipt, err := client.TransactionReceipt(ctx, common.HexToHash(row["tx_hash"].(string)))
		if errors.Is(err, ethereum.NotFound) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		included, err := client.HeaderByNumber(ctx, receipt.BlockNumber)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.BlockHash != included.Hash() || receipt.BlockHash.Hex() != row["included_hash"] {
			continue
		}
		if (receipt.Status == types.ReceiptStatusFailed) != (row["kind"] == "failed") {
			t.Fatal("receipt outcome differs from canonical inclusion")
		}
		anchor, err := f.backend.Client().HeaderByNumber(ctx, new(big.Int).SetUint64(row["source_observed_height"].(uint64)))
		if errors.Is(err, ethereum.NotFound) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if anchor.Hash().Hex() != row["visible_anchor"] || anchor.Time != row["visible_at"] {
			continue
		}
		visible = append(visible, row)
	}
	return visible
}

// No fill is sent while the fixture waits. A new canonical head is passed
// through the same planner process entry point before any money is reserved.
func recoverWarningPlan(t *testing.T, f *committeeEVM, request map[string]interface{}, raw []byte,
	history []warningAnchor, python, model, proposer string, exercise bool, write func(string, interface{})) ([]byte, []warningAnchor) {
	t.Helper()
	type result struct {
		Held     []string        `json:"held"`
		Emitted  []warningAnchor `json:"emitted_alerts"`
		Accepted []struct {
			ID string `json:"order_id"`
		} `json:"accepted_proposals"`
	}
	var first result
	if err := json.Unmarshal(raw, &first); err != nil {
		t.Fatal(err)
	}
	write("first_warning_plan.json", json.RawMessage(raw))
	history = append(history, first.Emitted...)
	if len(first.Held) == 0 {
		return raw, history
	}
	for i := 0; i < 37; i++ {
		f.backend.Commit()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	head, err := f.backend.Client().HeaderByNumber(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := request["snapshot"].(map[string]interface{})
	s["source_head"], s["source_head_hash"], s["observed_at"] = head.Number.Uint64(), head.Hash().Hex(), time.Now().Unix()
	c := request["context"].(map[string]interface{})
	c["flow_observed_at"], c["warning_alerts"] = head.Time, canonicalWarningHistory(t, f, history)
	input, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	write("release_request.json", json.RawMessage(input))
	cmd := exec.CommandContext(ctx, python, "-m", proposer, "--model", model)
	if exercise {
		cmd.Args = append(cmd.Args, "--exercise-dispatch")
	}
	cmd.Dir = filepath.Join("..", "solver")
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("release decision: %v %s", err, output)
	}
	var released result
	if err = json.Unmarshal(output, &released); err != nil {
		t.Fatal(err)
	}
	accepted := map[string]bool{}
	for _, a := range released.Accepted {
		accepted[a.ID] = true
	}
	for _, id := range first.Held {
		if !accepted[id] {
			t.Fatalf("held order %s did not return to the guarded local batch", id)
		}
	}
	write("release_evidence.json", map[string]interface{}{"held_orders": first.Held, "release_height": head.Number.Uint64(),
		"release_time": head.Time, "accepted_after_release": released.Accepted})
	return output, append(history, released.Emitted...)
}
