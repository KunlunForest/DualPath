//go:build integration

package main

// Gas measurement harness for the full per-order lifecycle.
// Measures, on a Geth simulated backend running the real compiled bytecode:
//   createOrderETH (source) -> fill (destination vault) -> settleOrder (source)
// for the stateless accountable-committee path (ECDSA and BLS backends, several
// committee sizes). The lifecycle is exactly create + fill + settle: no on-chain
// election transaction. A single source slot binds creation epoch and terminal state.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/node"
)

func newGasEVM(t *testing.T, keyCount int, options ...func(*node.Config, *ethconfig.Config)) *committeeEVM {
	t.Helper()
	f := &committeeEVM{t: t}
	alloc := types.GenesisAlloc{}
	for i := 0; i <= keyCount; i++ {
		key, e := crypto.ToECDSA(common.LeftPadBytes(big.NewInt(int64(i+1)).Bytes(), 32))
		if e != nil {
			t.Fatal(e)
		}
		f.keys = append(f.keys, key)
		alloc[crypto.PubkeyToAddress(key.PublicKey)] = types.Account{Balance: new(big.Int).Mul(eth, big.NewInt(1000000))}
	}
	f.backend = simulated.NewBackend(alloc, append([]func(*node.Config, *ethconfig.Config){simulated.WithBlockGasLimit(30_000_000)}, options...)...)
	t.Cleanup(func() { f.backend.Close() })
	return f
}

// deployDest loads an artifact from the destination-chain project.
func (f *committeeEVM) deployDest(name string, args ...interface{}) *evmContract {
	f.t.Helper()
	artifactRoot := os.Getenv("DUALPATH_TEST_ARTIFACT_ROOT")
	if artifactRoot == "" {
		artifactRoot = ".."
	}
	path := filepath.Join(artifactRoot, "destinationchain", "out", name+".sol", name+".json")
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
	address, tx, bound, e := bind.DeployContract(f.opts(0, nil), a, common.FromHex(artifact.Bytecode.Object), f.backend.Client(), args...)
	if e != nil {
		f.t.Fatalf("deploy %s: %v", name, e)
	}
	f.mined(tx)
	return &evmContract{address, a, bound}
}

type gasResult struct {
	Label       string
	N, Q        int
	Create      uint64
	Fill        uint64
	Settle      uint64
	Cert        int
	Total       uint64
	Signers     int
	EpochCreate uint64
}

func (g gasResult) String() string {
	return fmt.Sprintf("%-23s n=%-3d q=%-3d create=%-7d fill=%-6d settle=%-7d total=%-7d cert=%dB epochCreate=%d",
		g.Label, g.N, g.Q, g.Create, g.Fill, g.Settle, g.Total, g.Cert, g.EpochCreate)
}

func (f *committeeEVM) deadline() *big.Int {
	h, e := f.backend.Client().HeaderByNumber(context.Background(), nil)
	if e != nil {
		f.t.Fatal(e)
	}
	return new(big.Int).SetUint64(h.Time + 1800)
}

// accountableFixture builds the V2 committee stack with n members and quorum q.
func accountableFixture(t *testing.T, n, q int, options ...func(*node.Config, *ethconfig.Config)) *committeeEVM {
	return accountableFixtureWithFault(t, n, q, (n-1)/3, options...)
}

func accountableFixtureWithFault(t *testing.T, n, q, fault int, options ...func(*node.Config, *ethconfig.Config)) *committeeEVM {
	return fixtureWithBook(t, "OrderBook", n, q, fault, options...)
}

func fixtureWithBook(t *testing.T, book string, n, q, fault int, options ...func(*node.Config, *ethconfig.Config)) *committeeEVM {
	f := newGasEVM(t, max(10, n+3), options...)
	f.registry = f.deploy("CommitteeRegistry", eth, big.NewInt(3600))
	f.verifier = f.deploy("AccountableVerifier", f.registry.address)
	f.manager = f.deploy("AccountabilityManager", f.verifier.address)
	f.tx(f.registry, 0, nil, "bind", f.verifier.address, f.manager.address)
	for i := 0; i < n; i++ {
		ikm := crypto.Keccak256(common.LeftPadBytes(big.NewInt(int64(i+1)).Bytes(), 32))
		pk, e := bls.PublicKey(ikm)
		if e != nil {
			t.Fatal(e)
		}
		encoded, _ := bls.PublicKeyEIP(pk)
		pop, _ := bls.Possession(ikm)
		popEIP, _ := bls.SignatureEIP(pop)
		who := f.address(i + 1)
		digest := f.call(f.registry, "registrationDigest", who, encoded)[0].([32]byte)
		binding, _ := bls.Sign(ikm, digest[:])
		bindingEIP, _ := bls.SignatureEIP(binding)
		f.tx(f.registry, i+1, eth, "register", encoded, popEIP, bindingEIP)
		f.ikms = append(f.ikms, ikm)
		f.members = append(f.members, who)
	}
	f.epochCreateGas = f.tx(f.registry, 0, nil, "createEpoch", f.members, uint16(q), uint16(fault), common.HexToHash("0xabc")).GasUsed
	f.epoch = big.NewInt(1)
	f.solvers = f.deploy("SolverRegistry", big.NewInt(1000), big.NewInt(3600), big.NewInt(10))
	f.book = f.deploy(book, f.verifier.address, big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(1))
	f.tx(f.solvers, 0, nil, "setOrderBook", f.book.address)
	f.tx(f.verifier, 0, nil, "bindOrderBook", f.book.address)
	f.tx(f.verifier, 0, nil, "setRoute", big.NewInt(31338), common.Address{}, common.HexToAddress("0x1234"), common.Address{})
	solverKey := n + 1
	f.tx(f.solvers, solverKey, new(big.Int).Mul(eth, big.NewInt(100)), "register",
		[]*big.Int{big.NewInt(31338)}, []*big.Int{new(big.Int).Mul(eth, big.NewInt(100))})
	return f
}

func (f *committeeEVM) vaultFor(solverKey int) *evmContract {
	v := f.deployDest("FillVault")
	f.tx(v, solverKey, new(big.Int).Mul(eth, big.NewInt(10)), "depositETH")
	return v
}

// accountableLifecycle runs one full stateless order for one backend.
func accountableLifecycle(t *testing.T, scheme uint8, n, q, solverKey, recipientKey int) gasResult {
	f := accountableFixture(t, n, q)
	deadline := f.deadline()
	recipient := common.BytesToHash(f.address(recipientKey).Bytes())
	solver := f.address(solverKey)

	// Report first and subsequent orders separately. The liability counter shares
	// a slot with nonzero quorum fields, so both are nonzero-to-nonzero writes.
	// Storage access warmth resets for each transaction.
	cold := f.tx(f.book, 0, eth, "createOrderETH", big.NewInt(31338), recipient, deadline, big.NewInt(99))
	create := f.tx(f.book, 0, eth, "createOrderETH", big.NewInt(31338), recipient, deadline, big.NewInt(1))
	t.Logf("create: cold-epoch=%d steady=%d", cold.GasUsed, create.GasUsed)
	orderID, ctx := f.orderLocked(create)
	var logIndex uint64
	for _, l := range create.Logs {
		if l.Address == f.book.address && l.Topics[0] == f.book.abi.Events["OrderLocked"].ID {
			logIndex = uint64(l.Index)
		}
	}

	fill := committedFixtureFill(f, create, solverKey)

	s := f.statement(orderID, ctx, 2, solver, common.HexToHash("0xbb"))
	s.SourceBlock = create.BlockNumber
	s.SourceBlockHash = create.BlockHash
	s.SourceTxHash = create.TxHash
	s.SourceLogIndex = new(big.Int).SetUint64(logIndex)
	s.DestinationBlockHash = fill.BlockHash
	s.DestinationTxHash = fill.TxHash
	s.DestinationTimestamp = ctx.Terms.Deadline
	s.DestinationBlock = fill.BlockNumber
	terms := f.termsFor(ctx, solver, common.HexToHash("0xbb"))

	// No on-chain election exists in V2, so every settlement needs the raised quorum.
	if q+1 > n {
		t.Fatalf("raised quorum unavailable for n=%d q=%d", n, q)
	}
	signers := make([]int, 0, q+1)
	for i := 0; i <= q; i++ {
		signers = append(signers, i)
	}
	p := f.proof(s, terms, scheme, signers...)
	certBytes := len(f.encode(p))
	settle := f.tx(f.book, 0, nil, "settleOrder", orderID, terms, f.encode(p))

	label := "compact/ECDSA"
	if scheme == 1 {
		label = "compact/BLS"
	}
	total := create.GasUsed + fill.GasUsed + settle.GasUsed
	return gasResult{label, n, q, create.GasUsed, fill.GasUsed, settle.GasUsed, certBytes, total, q + 1, f.epochCreateGas}
}

func TestGasLifecycle(t *testing.T) {
	configs := []struct{ n, q int }{{4, 3}, {7, 5}, {10, 7}, {20, 14}, {50, 34}}
	var rows []gasResult
	for _, cfg := range configs {
		for _, scheme := range []uint8{0, 1} {
			rows = append(rows, accountableLifecycle(t, scheme, cfg.n, cfg.q, cfg.n+1, cfg.n+2))
		}
	}
	for _, r := range rows {
		t.Log(r.String())
	}
}
