//go:build integration

package main

import (
	"encoding/json"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// Python quotes NET native outputs. Check those exact quotes against unmodified
// deployed Solidity, which computes its service fee from GROSS msg.value.
func TestDefenseNativeFeeParity(t *testing.T) {
	python := os.Getenv("DUALPATH_DEFENSE_PYTHON")
	if python == "" {
		t.Skip("set isolated defense Python environment")
	}
	command := exec.Command(python, "-c", "import json;from agent_solver.defense.trace import Config,fee_for;print(json.dumps([{'amount':str(v),'fee':str(fee_for(v,Config()))} for v in (1,10**14,10**16,10**18,10**19+47)]))")
	command.Dir = filepath.Join("..", "solver")
	raw, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("quote: %v %s", err, raw)
	}
	var vectors []struct {
		Amount string `json:"amount"`
		Fee    string `json:"fee"`
	}
	if err = json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	f := accountableFixtureWithFault(t, 6, 4, 1)
	f.tx(f.book, 0, nil, "updateFeeParams", big.NewInt(5), big.NewInt(0), big.NewInt(0), big.NewInt(0))
	f.tx(f.book, 0, nil, "setGasFloorParams", big.NewInt(80000), big.NewInt(228019), big.NewInt(10000), big.NewInt(12), big.NewInt(36))
	for i, v := range vectors {
		amount, _ := new(big.Int).SetString(v.Amount, 10)
		fee, _ := new(big.Int).SetString(v.Fee, 10)
		gross := new(big.Int).Add(amount, fee)
		quoted := f.call(f.book, "calculateFeeWithGasPrice", gross, big.NewInt(31338), big.NewInt(1000000000))[0].(*big.Int)
		if quoted.Cmp(fee) != 0 {
			t.Fatalf("Python/Solidity fee mismatch for %s: %s != %s", amount, fee, quoted)
		}
		options := f.opts(0, gross)
		options.GasPrice = big.NewInt(1000000000)
		tx, err := f.book.bound.Transact(options, "createOrderETH", big.NewInt(31338), common.BytesToHash(f.address(8).Bytes()), f.deadline(), big.NewInt(int64(950000+i)))
		if err != nil {
			t.Fatal(err)
		}
		_, order := f.orderLocked(f.mined(tx))
		if order.Terms.Amount.Cmp(amount) != 0 || order.Terms.Fee.Cmp(fee) != 0 {
			t.Fatal("created terms differ from simulated terms")
		}
	}
	t.Logf("%d Python net-amount quotes matched Solidity quotes and actual funded native orders", len(vectors))
	if output := os.Getenv("DUALPATH_DEFENSE_FEE_OUTPUT"); output != "" {
		report, _ := json.MarshalIndent(map[string]interface{}{"status": "verified", "vectors": vectors, "actual_orders_created": len(vectors), "gas_price_wei": "1000000000", "native_fee_quoted_on": "gross msg.value"}, "", "  ")
		if err = os.MkdirAll(filepath.Dir(output), 0755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(output, report, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
