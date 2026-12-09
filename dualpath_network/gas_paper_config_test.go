//go:build integration

package main

// Reproduces the per-order gas figures quoted in the paper for the configuration the
// paper uses (3-of-5 ECDSA), in both generations:
//
// It also reports the deployment cost of every contract, because the initialization
// row of the paper's gas table is a sum of those.
//
// Run with:
//   go test -count=1 -tags integration -run TestGasPaperConfig -v ./...

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
)

// deployMeasured deploys a source-chain contract and returns the deployment gas.
func (f *committeeEVM) deployMeasured(name string, args ...interface{}) (*evmContract, uint64) {
	f.t.Helper()
	a, code := f.artifact(name)
	address, tx, bound, e := bind.DeployContract(f.opts(0, nil), a, code, f.backend.Client(), args...)
	if e != nil {
		f.t.Fatalf("deploy %s: %v", name, e)
	}
	r := f.mined(tx)
	return &evmContract{address, a, bound}, r.GasUsed
}

// destinationArtifact loads a contract from the destination-chain project.
func (f *committeeEVM) destinationArtifact(name string) (abi.ABI, []byte) {
	f.t.Helper()
	path := filepath.Join("..", "destinationchain", "out", name+".sol", name+".json")
	raw, e := os.ReadFile(path)
	if e != nil {
		f.t.Fatalf("read destination artifact: %v", e)
	}
	var artifact struct {
		ABI      json.RawMessage `json:"abi"`
		Bytecode struct {
			Object string `json:"object"`
		} `json:"bytecode"`
	}
	if e = json.Unmarshal(raw, &artifact); e != nil {
		f.t.Fatal(e)
	}
	a, e := abi.JSON(bytes.NewReader(artifact.ABI))
	if e != nil {
		f.t.Fatal(e)
	}
	return a, common.FromHex(artifact.Bytecode.Object)
}

func TestGasPaperConfig(t *testing.T) {
	const n, q = 5, 4

	// --- initialization: deploy the contracts in dependency order ---
	f := newGasEVM(t, n+3)
	var initGas uint64
	report := func(name string, gas uint64) {
		t.Logf("deploy %-22s = %d", name, gas)
		initGas += gas
	}

	_, gas := f.deployMeasured("SolverRegistry", big.NewInt(1000), big.NewInt(3600), big.NewInt(10))
	report("SolverRegistry", gas)
	_, gas = f.deployMeasured("CommitteeRegistry", eth, big.NewInt(3600))
	report("CommitteeRegistry", gas)
	verifier, gas := f.deployMeasured("AccountableVerifier", f.address(1))
	report("AccountableVerifier", gas)
	_, gas = f.deployMeasured("AccountabilityManager", verifier.address)
	report("AccountabilityManager", gas)
	_, gas = f.deployMeasured("OrderBook", verifier.address, big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(1))
	report("OrderBook", gas)
	destABI, destCode := f.destinationArtifact("FillVault")
	_, tx, _, e := bind.DeployContract(f.opts(0, nil), destABI, destCode, f.backend.Client())
	if e != nil {
		t.Fatalf("deploy FillVault: %v", e)
	}
	report("FillVault", f.mined(tx).GasUsed)
	t.Logf("init total (6 deployments, no configuration) = %d", initGas)

	// NOTE: the paper quotes a 3-of-5 committee. CommitteeRegistry rejects it
	// (createEpoch: 2q > n + f with f = (n-1)/3 gives q >= 4 for n = 5), and a
	// stateless settlement additionally needs q+1 signatures. The comparable
	// configuration is therefore 4-of-5, which settles with 5 signatures.
	v2 := accountableLifecycle(t, 0, n, q, n+1, n+2)
	t.Logf("per-order stateless/ECDSA  create=%d fill=%d settle=%d total=%d",
		v2.Create, v2.Fill, v2.Settle, v2.Total)
	t.Logf("lifecycle = create + fill + settle; no election tx, no per-order record")
}
