//go:build integration

package main

import (
	"context"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/node"
)

func batchRPCOption(t *testing.T, chain uint64) (string, func(*node.Config, *ethconfig.Config)) {
	t.Helper()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return fmt.Sprintf("http://127.0.0.1:%d", port), func(n *node.Config, e *ethconfig.Config) {
		n.HTTPHost = "127.0.0.1"
		n.HTTPPort = port
		n.HTTPModules = []string{"eth", "net", "web3"}
		n.HTTPVirtualHosts = []string{"127.0.0.1", "localhost"}
		c := *e.Genesis.Config
		c.ChainID = new(big.Int).SetUint64(chain)
		e.Genesis.Config = &c
	}
}

type batchNodeFixture struct {
	f, d       *committeeEVM
	solver     *SolverEngine
	validators []*ValidatorEngine
	ids        []string
}

func newBatchNodeFixture(t *testing.T, count int, servePeers bool) *batchNodeFixture {
	t.Helper()
	srcURL, srcOption := batchRPCOption(t, 1337)
	dstURL, dstOption := batchRPCOption(t, 31339)
	f := accountableFixtureWithFault(t, 6, 4, 1, srcOption)
	d := newGasEVM(t, 10, dstOption)
	vault := d.deployDest("FillVault")
	d.tx(vault, 0, nil, "bindRoute", big.NewInt(1337), f.book.address, common.Address{}, common.Address{})
	f.tx(f.verifier, 0, nil, "setRoute", big.NewInt(31339), common.Address{}, vault.address, common.Address{})
	src, e := ethclient.Dial(srcURL)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(src.Close)
	dst, e := ethclient.Dial(dstURL)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(dst.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := DualPathNodeConfig{Committee: &CommitteeConfig{Scheme: "bls"}, SourceChain: ChainConfig{ChainID: 1337}, DestinationChains: []ChainConfig{{ChainID: 31339}}}
	cfg.Contracts.OrderBook = f.book.address.Hex()
	cfg.Contracts.Verifier = f.verifier.address.Hex()
	cfg.Contracts.FillVaults = map[uint64]string{31339: vault.address.Hex()}
	policy, e := cfg.FinalityPolicyHash()
	if e != nil {
		t.Fatal(e)
	}
	f.tx(f.registry, 0, nil, "createEpoch", f.members, uint16(4), uint16(1), policy)
	f.epoch = big.NewInt(2)
	book, e := NewOrderBook(f.book.address.Hex(), src)
	if e != nil {
		t.Fatal(e)
	}
	fixture := &batchNodeFixture{f: f, d: d}
	// An independent solver plus five signing validators; the sixth withholds.
	for i := 0; i < 6; i++ {
		who := f.address(7)
		var ikm []byte
		if i > 0 {
			who = f.members[i-1]
			ikm = f.ikms[i-1]
		}
		store := testStore(t)
		committee := &committeeClient{client: src, verifier: f.verifier.address, registry: f.registry.address, va: f.verifier.abi, ra: f.registry.abi, scheme: 1, policy: policy, ikm: ikm}
		ve := &ValidatorEngine{cfg: cfg, committee: committee, store: store, sourceClient: src, destinationClients: map[uint64]*ethclient.Client{31339: dst}, orderBookInfo: book, fromAddr: who, ctx: ctx}
		fixture.validators = append(fixture.validators, ve)
	}
	solver := NewSolverEngine(cfg, fixture.validators[0].store, src, map[uint64]*ethclient.Client{31339: dst}, book, nil, nil, f.keys[7], f.address(7), ctx)
	solver.validator = fixture.validators[0]
	fixture.solver = solver
	if servePeers {
		for _, ve := range fixture.validators[1:] {
			sv := &DualPathNode{validator: ve}
			mux := http.NewServeMux()
			mux.HandleFunc("/v2/batch/sign", sv.handleBatchSign)
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			solver.cfg.Peers = append(solver.cfg.Peers, PeerNode{URL: server.URL, Address: ve.fromAddr.Hex()})
		}
	}
	for i := 0; i < count; i++ {
		create := f.tx(f.book, 0, eth, "createOrderETH", big.NewInt(31339), common.BytesToHash(f.address(8).Bytes()), f.deadline(), big.NewInt(int64(i+999)))
		id, o := f.orderLocked(create)
		fill := d.tx(vault, 7, o.Terms.Amount, "fillCommittedETH", id, committedFillTerms(1337, f.book.address, o.Terms), create.TxHash)
		record, e := ParseFillTxHash(vault.abi, vault.address, fill, id)
		if e != nil {
			t.Fatal(e)
		}
		var lockLog, fillLog *types.Log
		for _, l := range create.Logs {
			if l.Address == f.book.address {
				lockLog = l
			}
		}
		for _, l := range fill.Logs {
			if l.Address == vault.address {
				fillLog = l
			}
		}
		sh, _ := src.HeaderByNumber(ctx, create.BlockNumber)
		dh, _ := dst.HeaderByNumber(ctx, fill.BlockNumber)
		order := &StoredOrder{OrderID: id.Hex(), User: o.Terms.User.Hex(), Token: o.Terms.Token.Hex(), Amount: o.Terms.Amount.String(), Fee: o.Terms.Fee.String(), DestinationChain: 31339, Recipient: common.Hash(o.Terms.Recipient).Hex(), Solver: f.address(7).Hex(), Status: StatusFilled, SourceTxHash: create.TxHash.Hex(), SourceBlock: create.BlockNumber.Uint64(), Timeout: o.Terms.Deadline.Int64(), Salt: o.Terms.Salt.String(), Epoch: o.Epoch.Uint64()}
		lock := &StoredLock{OrderID: order.OrderID, User: order.User, Token: order.Token, Amount: order.Amount, Fee: order.Fee, DestinationChain: 31339, Recipient: order.Recipient, SourceTxHash: order.SourceTxHash, SourceBlock: order.SourceBlock, Deadline: order.Timeout, Salt: order.Salt, Epoch: order.Epoch}
		paid := &StoredFill{OrderID: id.Hex(), Solver: order.Solver, Token: order.Token, Amount: order.Amount, Recipient: f.address(8).Hex(), SourceChainID: 1337, FillTxHash: common.Hash(record).Hex(), FillBlock: fill.BlockNumber.Uint64(), FillTx: fill.TxHash.Hex()}
		for _, ve := range fixture.validators {
			if e = ve.store.commitObservedBlock(1337, sh, []observedEvent{{Log: *lockLog, Kind: "lock", OrderID: id.Hex(), Order: order, Lock: lock}}); e != nil {
				t.Fatal(e)
			}
			if e = ve.store.commitObservedBlock(31339, dh, []observedEvent{{Log: *fillLog, Kind: "fill", OrderID: id.Hex(), Fill: paid}}); e != nil {
				t.Fatal(e)
			}
			if e = ve.store.UpdateStatus(id.Hex(), StatusFilled, map[string]interface{}{"fillTxHash": common.Hash(record).Hex()}); e != nil {
				t.Fatal(e)
			}
		}
		fixture.ids = append(fixture.ids, id.Hex())
	}
	t.Cleanup(func() { cancel(); solver.stopSettlement() })
	return fixture
}

func (x *batchNodeFixture) finalize(t *testing.T) {
	t.Helper()
	for i := 0; i < 64; i++ {
		x.f.backend.Commit()
		x.d.backend.Commit()
	}
	for _, id := range x.ids {
		if e := x.solver.validator.checkSettlementFinality(id); e != nil {
			t.Fatalf("fixture not finalized: %v", e)
		}
	}
}
func (x *batchNodeFixture) deliverSingles(t *testing.T) {
	t.Helper()
	for _, id := range x.ids {
		s, terms, e := x.solver.validator.settlementStatement(id)
		if e != nil {
			t.Fatal(e)
		}
		proof := x.f.proof(s, terms, 1, 0, 1, 2, 3, 4)
		if e = x.solver.acceptV2Proof(id, "0x"+common.Bytes2Hex(x.f.encode(proof))); e != nil {
			t.Fatal(e)
		}
	}
}
func waitBatchCondition(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for batch condition")
}

func TestBatchNodeFinalityGateAndNetworkSettlement(t *testing.T) {
	x := newBatchNodeFixture(t, 2, true)
	if e := x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	var count int
	if e := x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_windows`).Scan(&count); e != nil || count != 0 {
		t.Fatal("batch timer started before both chains finalized")
	}
	x.finalize(t)
	x.solver.cfg.Threshold = 100 // Legacy byte-count heuristics must not gate real V2 proofs.
	x.deliverSingles(t)
	if e := x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	waitBatchCondition(t, func() bool {
		var n int
		_ = x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_shares`).Scan(&n)
		return n == 5
	})
	if e := x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.SettleTxHash != "" })
	a, _ := x.solver.store.GetOrder(x.ids[0])
	b, _ := x.solver.store.GetOrder(x.ids[1])
	if a.SettleTxHash != b.SettleTxHash {
		t.Fatal("orders did not share one source transaction")
	}
	x.f.backend.Commit()
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.Status == StatusSettleIncluded })
	for _, id := range x.ids {
		if !x.f.call(x.f.book, "isSpent", common.HexToHash(id))[0].(bool) {
			t.Fatal("batch did not settle")
		}
	}
	t.Log("two independent finalized chains, five HTTP BLS root shares, one batch transaction; no extra source block required for collection")
}

func TestBatchNodeThreeBlockFallbackAndImmediateMode(t *testing.T) {
	for _, mode := range []string{"single_low_traffic", "batch_signers_unavailable", "immediate"} {
		t.Run(mode, func(t *testing.T) {
			count := 1
			if mode == "batch_signers_unavailable" {
				count = 2
			}
			x := newBatchNodeFixture(t, count, false)
			if mode == "immediate" {
				x.solver.cfg.SettlementBatch = &SettlementBatchConfig{Disabled: true}
			}
			x.finalize(t)
			x.deliverSingles(t)
			head, _ := x.solver.sourceClient.HeaderByNumber(context.Background(), nil)
			if e := x.solver.settlementStep(); e != nil {
				t.Fatal(e)
			}
			if mode != "immediate" {
				for step := 0; step < 2; step++ {
					x.f.backend.Commit()
					if e := x.solver.settlementStep(); e != nil {
						t.Fatal(e)
					}
					for _, id := range x.ids {
						o, _ := x.solver.store.GetOrder(id)
						if o.SettleTxHash != "" {
							t.Fatal("low traffic fallback before configured deadline")
						}
					}
				}
				x.f.backend.Commit()
				if e := x.solver.settlementStep(); e != nil {
					t.Fatal(e)
				}
			}
			waitBatchCondition(t, func() bool {
				for _, id := range x.ids {
					o, _ := x.solver.store.GetOrder(id)
					if o.SettleTxHash == "" {
						return false
					}
				}
				return true
			})
			if mode != "immediate" {
				for _, id := range x.ids {
					w, e := x.solver.store.batchWindow(x.solver.cfg.Contracts.Verifier, id, head.Number.Uint64()+3, 3)
					if e != nil || !w.Expired || w.Deadline != head.Number.Uint64()+3 {
						t.Fatal("fallback extended three-block deadline")
					}
				}
			}
			x.f.backend.Commit()
			waitBatchCondition(t, func() bool {
				for _, id := range x.ids {
					o, _ := x.solver.store.GetOrder(id)
					if o.Status != StatusSettleIncluded {
						return false
					}
				}
				return true
			})
			t.Logf("%s: broadcast attempted at source-head delta <= 3; mining checked separately", mode)
		})
	}
}

func TestBatchReadyAtDeadlineUsesExistingRoot(t *testing.T) {
	x := newBatchNodeFixture(t, 2, true)
	x.finalize(t)
	x.deliverSingles(t)
	if e := x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	waitBatchCondition(t, func() bool {
		var n int
		_ = x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_shares`).Scan(&n)
		return n == 5
	})
	// Do not run the scheduler until exactly the deadline. A completed root is
	// broadcast immediately; no new signatures or extra collection round needed.
	for i := 0; i < 3; i++ {
		x.f.backend.Commit()
	}
	if e := x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	waitBatchCondition(t, func() bool {
		for _, id := range x.ids {
			o, _ := x.solver.store.GetOrder(id)
			if o.SettleTxHash == "" {
				return false
			}
		}
		return true
	})
	a, _ := x.solver.store.GetOrder(x.ids[0])
	b, _ := x.solver.store.GetOrder(x.ids[1])
	if a.SettleTxHash != b.SettleTxHash {
		t.Fatal("ready root was split at deadline")
	}
	x.f.backend.Commit()
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.Status == StatusSettleIncluded })
}

func TestBatchLateSingleProofDoesNotRestartWindow(t *testing.T) {
	x := newBatchNodeFixture(t, 1, false)
	x.finalize(t)
	if e := x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	head, _ := x.solver.sourceClient.HeaderByNumber(context.Background(), nil)
	for i := 0; i < 3; i++ {
		x.f.backend.Commit()
	}
	if e := x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	o, _ := x.solver.store.GetOrder(x.ids[0])
	if o.SettleTxHash != "" {
		t.Fatal("submitted without an authorized certificate")
	}
	x.deliverSingles(t)
	if e := x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.SettleTxHash != "" })
	w, e := x.solver.store.batchWindow(x.solver.cfg.Contracts.Verifier, x.ids[0], head.Number.Uint64()+3, 3)
	if e != nil || w.First != head.Number.Uint64() || !w.Expired {
		t.Fatal("late proof reset the window")
	}
	x.f.backend.Commit()
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.Status == StatusSettleIncluded })
}
