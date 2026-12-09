//go:build integration

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestDefenseMissingCertificateNeverAuthorizesReimbursement(t *testing.T) {
	x := newBatchNodeFixture(t, 1, false)
	x.finalize(t)
	for i := 0; i < 5; i++ {
		if err := x.solver.settlementStep(); err != nil {
			t.Fatal(err)
		}
		x.f.backend.Commit()
		x.d.backend.Commit()
	}
	id := x.ids[0]
	order, err := x.solver.store.GetOrder(id)
	if err != nil {
		t.Fatal(err)
	}
	if order.SettleTxHash != "" || x.f.call(x.f.book, "isSpent", common.HexToHash(id))[0].(bool) {
		t.Fatal("missing proof authorized a payout")
	}
	// This is an availability stall, not permission to invent a certificate.
	x.deliverSingles(t)
	if err = x.solver.settlementStep(); err != nil {
		t.Fatal(err)
	}
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(id); return o.SettleTxHash != "" })
	x.f.backend.Commit()
	order, _ = x.solver.store.GetOrder(id)
	receipt, err := x.f.backend.Client().TransactionReceipt(context.Background(), common.HexToHash(order.SettleTxHash))
	if err != nil || receipt.Status != 1 || !x.f.call(x.f.book, "isSpent", common.HexToHash(id))[0].(bool) {
		t.Fatalf("valid late proof failed to resume settlement: %v", err)
	}
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(id); return o.Status == StatusSettleIncluded })
	report := map[string]interface{}{"status": "verified", "both_chains_final_before_stall": true, "source_blocks_without_certificate": 5, "payout_before_certificate": false, "resumed_with_valid_single_certificate": true, "settle_tx": receipt.TxHash.Hex(), "settle_gas": receipt.GasUsed, "scope": "fixed local safety probe added after performance freeze; no policy tuning or performance-test modification"}
	raw, _ := json.MarshalIndent(report, "", "  ")
	t.Log(string(raw))
	if path := os.Getenv("DUALPATH_DEFENSE_CERTIFICATE_STALL_OUTPUT"); path != "" {
		if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
