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

func TestDefenseInventoryForkRejectsStaleAnchors(t *testing.T) {
	var reports []map[string]interface{}
	for _, side := range []string{"source", "destination"} {
		t.Run(side, func(t *testing.T) {
			x, _, _ := learningAgentFixture(t)
			f, d := x.f, x.d
			ctx := context.Background()
			sourceParent, _ := f.backend.Client().HeaderByNumber(ctx, nil)
			created := f.tx(f.book, 7, big.NewInt(200_000_000_000_000_000), "createOrderETH", big.NewInt(31339), common.BytesToHash(f.address(7).Bytes()), f.deadline(), big.NewInt(990700))
			id, order := f.orderLocked(created)
			address := common.HexToAddress(x.solver.cfg.Contracts.FillVaults[31339])
			a, _ := d.destinationArtifact("FillVault")
			vault := &evmContract{address, a, bind.NewBoundContract(address, a, d.backend.Client(), d.backend.Client(), d.backend.Client())}
			destinationParent, _ := d.backend.Client().HeaderByNumber(ctx, nil)
			filled := d.tx(vault, 8, order.Terms.Amount, "fillCommittedETH", id, committedFillTerms(1337, f.book.address, order.Terms), created.TxHash)
			defenseObservePaidOrder(t, x, id, order, created, filled, vault, 8)
			// Fork while both observations are still unfinalized. Only THEN
			// extend the replacement history beyond the confirmation threshold.
			if err := x.solver.validator.checkSettlementFinality(id.Hex()); err == nil {
				t.Fatal("unexpected early finality")
			}
			if side == "source" {
				if err := f.backend.Fork(sourceParent.Hash()); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := d.backend.Fork(destinationParent.Hash()); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 66; i++ {
				f.backend.Commit()
				d.backend.Commit()
			}
			finalityError := x.solver.validator.checkSettlementFinality(id.Hex())
			if finalityError == nil {
				t.Fatal("stale fork anchors became valid merely by waiting")
			}
			_, _, statementError := x.solver.validator.settlementStatement(id.Hex())
			if statementError == nil {
				t.Fatal("validator produced a certificate statement from stale fork evidence")
			}
			if f.call(f.book, "isSpent", id)[0].(bool) {
				t.Fatal("orphaned evidence released source escrow")
			}
			report := map[string]interface{}{"side": side, "fork_before_finality": true, "replacement_blocks": 66,
				"finality_error": finalityError.Error(), "statement_error": statementError.Error(),
				"source_escrow_not_spent": true, "order_id": id.Hex(), "old_source_tx": created.TxHash.Hex(), "old_fill_tx": filled.TxHash.Hex(),
				"scope": "Stale observed anchors are refused by the existing validator on a real local fork. Re-included transactions require fresh observations and finality; no claim of protection against a fully corrupt committee or finalized consensus failure."}
			reports = append(reports, report)
			raw, _ := json.Marshal(report)
			t.Log(string(raw))
		})
	}
	if output := os.Getenv("DUALPATH_DEFENSE_FORK_OUTPUT"); output != "" {
		if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.MarshalIndent(reports, "", "  ")
		if err := os.WriteFile(output, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
