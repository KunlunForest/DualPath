//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Uses the existing real-bytecode, two-node and HTTP BLS committee fixtures.
// Private keys stay in this local test executor, never in the Python agent input.
func learningAgentFixture(t *testing.T) (*batchNodeFixture, string, string) {
	t.Helper()
	su, so := batchRPCOption(t, 1337)
	du, do := batchRPCOption(t, 31339)
	f := accountableFixtureWithFault(t, 6, 4, 1, so)
	d := newGasEVM(t, 10, do)
	vault := d.deployDest("FillVault")
	d.tx(vault, 0, nil, "bindRoute", big.NewInt(1337), f.book.address, common.Address{}, common.Address{})
	f.tx(f.verifier, 0, nil, "setRoute", big.NewInt(31339), common.Address{}, vault.address, common.Address{})
	src, e := ethclient.Dial(su)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(src.Close)
	dst, e := ethclient.Dial(du)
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
	x := &batchNodeFixture{f: f, d: d}
	for i := 0; i < 6; i++ {
		who := f.address(7)
		var ikm []byte
		if i > 0 {
			who, ikm = f.members[i-1], f.ikms[i-1]
		}
		committee := &committeeClient{client: src, verifier: f.verifier.address, registry: f.registry.address, va: f.verifier.abi, ra: f.registry.abi, scheme: 1, policy: policy, ikm: ikm}
		ve := &ValidatorEngine{cfg: cfg, committee: committee, store: testStore(t), sourceClient: src, destinationClients: map[uint64]*ethclient.Client{31339: dst}, orderBookInfo: book, fromAddr: who, ctx: ctx}
		x.validators = append(x.validators, ve)
	}
	x.solver = NewSolverEngine(cfg, x.validators[0].store, src, map[uint64]*ethclient.Client{31339: dst}, book, nil, nil, f.keys[7], f.address(7), ctx)
	x.solver.validator = x.validators[0]
	for _, ve := range x.validators[1:] {
		n := &DualPathNode{validator: ve}
		mux := http.NewServeMux()
		mux.HandleFunc("/v2/batch/sign", n.handleBatchSign)
		server := httptest.NewServer(mux)
		t.Cleanup(server.Close)
		x.solver.cfg.Peers = append(x.solver.cfg.Peers, PeerNode{URL: server.URL, Address: ve.fromAddr.Hex()})
	}
	t.Cleanup(func() { cancel(); x.solver.stopSettlement() })
	return x, su, du
}

func TestLearningAgentLocalDeployment(t *testing.T) {
	model, output := os.Getenv("DUALPATH_AGENT_MODEL"), os.Getenv("DUALPATH_AGENT_OUTPUT")
	if model == "" || output == "" {
		t.Skip("set DUALPATH_AGENT_MODEL and DUALPATH_AGENT_OUTPUT for the controlled local demo")
	}
	if e := os.MkdirAll(output, 0755); e != nil {
		t.Fatal(e)
	}
	write := func(name string, data interface{}) {
		raw, e := json.MarshalIndent(data, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(output, name), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	x, sourceURL, destinationURL := learningAgentFixture(t)
	f, d := x.f, x.d
	ctx := context.Background()
	minFee := big.NewInt(5_000_000_000_000_000)
	f.tx(f.book, 0, nil, "updateFeeParams", big.NewInt(0), big.NewInt(0), big.NewInt(0), minFee)
	type candidate struct {
		id      common.Hash
		o       orderContext
		receipt *types.Receipt
	}
	candidates := map[string]candidate{}
	var orders []map[string]interface{}
	for i, value := range []int64{150_000_000_000_000_000, 200_000_000_000_000_000, 300_000_000_000_000_000, 450_000_000_000_000_000} {
		r := f.tx(f.book, 0, big.NewInt(value), "createOrderETH", big.NewInt(31339), common.BytesToHash(f.address(8).Bytes()), f.deadline(), big.NewInt(int64(80000+i)))
		id, o := f.orderLocked(r)
		candidates[id.Hex()] = candidate{id, o, r}
		orders = append(orders, map[string]interface{}{
			"order_id": id.Hex(), "epoch": o.Epoch.Uint64(), "status": "PENDING", "assigned_solver": nil,
			"destination_chain": 31339, "recipient": strings.ToLower(f.address(8).Hex()), "amount_wei": o.Terms.Amount.String(), "fee_wei": o.Terms.Fee.String(),
			"timeout": o.Terms.Deadline.Int64(), "source_block": r.BlockNumber.Uint64(), "source_canonical": true, "source_finalized": false,
			"destination_canonical": false, "destination_finalized": false, "fill_gas": 300000, "settle_gas": 400000, "estimated_settlement_blocks": 18,
			"eligible_source_block": nil, "single_certificate_observed": false})
	}
	f.backend.Commit()
	f.backend.Commit()
	head, _ := f.backend.Client().HeaderByNumber(ctx, nil)
	sb, _ := f.backend.Client().BalanceAt(ctx, f.address(7), nil)
	db, _ := d.backend.Client().BalanceAt(ctx, f.address(7), nil)
	// Fixture wallets contain development funds. Protect the excess with hard
	// reserves so the admitted round has a bounded spendable budget.
	sr := new(big.Int).Sub(sb, big.NewInt(400_000_000_000_000_000))
	dr := new(big.Int).Sub(db, big.NewInt(1_900_000_000_000_000_000))
	policy := map[string]interface{}{"version": 1, "solver": strings.ToLower(f.address(7).Hex()), "source_chain_id": 1337, "supported_destination_chains": []int{31339},
		"max_order_wei": "350000000000000000", "max_inflight_wei": "550000000000000000", "min_profit_wei": "1000000000000", "min_confirmations": 2,
		"native_reserve_wei": map[string]string{"1337": sr.String(), "31339": dr.String()}, "max_snapshot_age_seconds": 30, "max_batch_wait_blocks": 3, "max_batch_orders": 8}
	snapshot := map[string]interface{}{"version": 1, "sequence": 1, "observed_at": time.Now().Unix(), "source_head": head.Number.Uint64(), "source_head_hash": head.Hash().Hex(),
		"solver": strings.ToLower(f.address(7).Hex()), "source_chain_id": 1337, "portfolio_complete": true, "inflight_wei": "0", "orders": orders, "batch_certificates": []interface{}{},
		"chains": []map[string]interface{}{{"chain_id": 1337, "healthy": true, "native_asset": "ETH", "free_native_wei": sb.String(), "gas_price_wei": "1000000000"},
			{"chain_id": 31339, "healthy": true, "native_asset": "ETH", "free_native_wei": db.String(), "gas_price_wei": "1000000000"}}}
	// Historical features are derived from the actual source order receipts.
	// No future fills, settlement times, or attack labels enter the planner.
	var history []map[string]interface{}
	for offset := int64(11); offset >= 0; offset-- {
		block := head.Number.Int64() - offset
		amount := new(big.Int)
		count := 0
		for _, c := range candidates {
			if c.receipt.BlockNumber.Int64() == block {
				amount.Add(amount, c.o.Terms.Amount)
				count++
			}
		}
		ethAmount, _ := new(big.Float).Quo(new(big.Float).SetInt(amount), big.NewFloat(1e18)).Float64()
		history = append(history, map[string]interface{}{"amount_eth": ethAmount, "count": count})
	}
	request := map[string]interface{}{"snapshot": snapshot, "operator_policy": policy, "context": map[string]interface{}{"destination_initial": int64(2_000_000_000_000_000_000),
		"backlog": 0, "ewma": 18, "recent_volume": 1.1, "source_surplus_wei": int64(400_000_000_000_000_000), "incoming_wei": 0,
		"arrival_history": history, "settlement_ewma": 13, "active_positions": []interface{}{}, "incoming_transfers": []interface{}{},
		"transfer_delay_blocks": 5, "transfer_fee_wei": int64(120_000_000_000_000)}}
	// Same two-source-block history bins as the receipt pretraining corpus.
	actorByOrder := map[string]string{}
	actorFeatures := map[string][]float64{}
	for _, c := range candidates {
		actorByOrder[c.id.Hex()] = strings.ToLower(c.o.Terms.User.Hex())
	}
	for _, actor := range actorByOrder {
		counts, amounts := make([]float64, 12), make([]float64, 12)
		for _, c := range candidates {
			lag := int64(head.Number.Uint64()/2) - int64(c.receipt.BlockNumber.Uint64()/2)
			if strings.ToLower(c.o.Terms.User.Hex()) == actor && lag >= 0 && lag < 12 {
				amount, _ := new(big.Float).Quo(new(big.Float).SetInt(c.o.Terms.Amount), big.NewFloat(1e18)).Float64()
				amounts[11-lag] += amount
				counts[11-lag]++
			}
		}
		values := []float64{}
		for i := 0; i < 12; i++ {
			values = append(values, math.Log1p(amounts[i]/.1), math.Log1p(counts[i]))
		}
		actorFeatures[actor] = values
	}
	request["context"].(map[string]interface{})["order_actors"] = actorByOrder
	request["context"].(map[string]interface{})["actor_features"] = actorFeatures
	request["context"].(map[string]interface{})["actor_exposure_wei"] = map[string]string{}
	write("agent_request.json", request)
	raw, _ := json.Marshal(request)
	proposer := os.Getenv("DUALPATH_AGENT_PROPOSER")
	if proposer == "" {
		proposer = "agent_solver.liquidity_control.propose"
	}
	if proposer != "agent_solver.liquidity_control.propose" && proposer != "agent_solver.liquidity_predictive.propose" && proposer != "agent_solver.behavior.propose" {
		t.Fatal("unsupported local demo proposer")
	}
	command := exec.Command("python3", "-m", proposer, "--model", model)
	command.Dir = filepath.Join("..", "solver")
	command.Stdin = bytes.NewReader(raw)
	result, e := command.CombinedOutput()
	if e != nil {
		t.Fatalf("trained agent proposal failed: %v: %s", e, result)
	}
	if e = os.WriteFile(filepath.Join(output, "agent_plan.json"), result, 0600); e != nil {
		t.Fatal(e)
	}
	var plan struct {
		Accepted []struct {
			Kind    string `json:"kind"`
			OrderID string `json:"order_id"`
		} `json:"accepted_proposals"`
		Profile           int               `json:"selected_profile"`
		BehaviorForecasts []json.RawMessage `json:"behavior_forecasts"`
	}
	if e = json.Unmarshal(result, &plan); e != nil {
		t.Fatal(e)
	}
	if proposer == "agent_solver.behavior.propose" && len(plan.BehaviorForecasts) == 0 {
		t.Fatal("behavior model was not invoked on actual history")
	}
	if len(plan.Accepted) < 2 {
		t.Fatalf("expected at least two feasible local demo orders, got %d", len(plan.Accepted))
	}
	vaultAddress := common.HexToAddress(x.solver.cfg.Contracts.FillVaults[31339])
	a, _ := d.destinationArtifact("FillVault")
	vault := &evmContract{vaultAddress, a, bind.NewBoundContract(vaultAddress, a, d.backend.Client(), d.backend.Client(), d.backend.Client())}
	selectedAmount := new(big.Int)
	var receipts []map[string]interface{}
	for _, action := range plan.Accepted {
		c, ok := candidates[action.OrderID]
		if !ok || action.Kind != "claim" {
			t.Fatal("agent returned an unknown or unauthorized action")
		}
		selectedAmount.Add(selectedAmount, c.o.Terms.Amount)
		if selectedAmount.Cmp(big.NewInt(550_000_000_000_000_000)) > 0 || c.o.Terms.Amount.Cmp(big.NewInt(350_000_000_000_000_000)) > 0 {
			t.Fatal("operator budget violated")
		}
		fill := d.tx(vault, 7, c.o.Terms.Amount, "fillCommittedETH", c.id, committedFillTerms(1337, f.book.address, c.o.Terms), c.receipt.TxHash)
		record, e := ParseFillTxHash(vault.abi, vault.address, fill, c.id)
		if e != nil {
			t.Fatal(e)
		}
		var lockLog, fillLog *types.Log
		for _, l := range c.receipt.Logs {
			if l.Address == f.book.address {
				lockLog = l
			}
		}
		for _, l := range fill.Logs {
			if l.Address == vault.address {
				fillLog = l
			}
		}
		sh, _ := x.solver.sourceClient.HeaderByNumber(ctx, c.receipt.BlockNumber)
		dh, _ := d.backend.Client().HeaderByNumber(ctx, fill.BlockNumber)
		order := &StoredOrder{OrderID: c.id.Hex(), User: c.o.Terms.User.Hex(), Token: c.o.Terms.Token.Hex(), Amount: c.o.Terms.Amount.String(), Fee: c.o.Terms.Fee.String(), DestinationChain: 31339,
			Recipient: common.Hash(c.o.Terms.Recipient).Hex(), Solver: f.address(7).Hex(), Status: StatusFilled, SourceTxHash: c.receipt.TxHash.Hex(), SourceBlock: c.receipt.BlockNumber.Uint64(), Timeout: c.o.Terms.Deadline.Int64(), Salt: c.o.Terms.Salt.String(), Epoch: c.o.Epoch.Uint64()}
		lock := &StoredLock{OrderID: order.OrderID, User: order.User, Token: order.Token, Amount: order.Amount, Fee: order.Fee, DestinationChain: 31339, Recipient: order.Recipient, SourceTxHash: order.SourceTxHash, SourceBlock: order.SourceBlock, Deadline: order.Timeout, Salt: order.Salt, Epoch: order.Epoch}
		paid := &StoredFill{OrderID: c.id.Hex(), Solver: order.Solver, Token: order.Token, Amount: order.Amount, Recipient: f.address(8).Hex(), SourceChainID: 1337, FillTxHash: common.Hash(record).Hex(), FillBlock: fill.BlockNumber.Uint64(), FillTx: fill.TxHash.Hex()}
		for _, ve := range x.validators {
			if e = ve.store.commitObservedBlock(1337, sh, []observedEvent{{Log: *lockLog, Kind: "lock", OrderID: c.id.Hex(), Order: order, Lock: lock}}); e != nil {
				t.Fatal(e)
			}
			if e = ve.store.commitObservedBlock(31339, dh, []observedEvent{{Log: *fillLog, Kind: "fill", OrderID: c.id.Hex(), Fill: paid}}); e != nil {
				t.Fatal(e)
			}
			if e = ve.store.UpdateStatus(c.id.Hex(), StatusFilled, map[string]interface{}{"fillTxHash": common.Hash(record).Hex()}); e != nil {
				t.Fatal(e)
			}
		}
		x.ids = append(x.ids, c.id.Hex())
		receipts = append(receipts, map[string]interface{}{"order_id": c.id.Hex(), "create_tx": c.receipt.TxHash.Hex(), "fill_tx": fill.TxHash.Hex(), "create_gas": c.receipt.GasUsed, "fill_gas": fill.GasUsed})
	}
	if e = x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	var windows int
	_ = x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_windows`).Scan(&windows)
	if windows != 0 {
		t.Fatal("settlement began before dual-chain finality")
	}
	x.finalize(t)
	x.deliverSingles(t)
	if e = x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	waitBatchCondition(t, func() bool {
		var n int
		_ = x.solver.store.db.QueryRow(`SELECT COUNT(*) FROM batch_shares`).Scan(&n)
		return n == 5
	})
	if e = x.solver.settlementStep(); e != nil {
		t.Fatal(e)
	}
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.SettleTxHash != "" })
	f.backend.Commit()
	waitBatchCondition(t, func() bool { o, _ := x.solver.store.GetOrder(x.ids[0]); return o.Status == StatusSettleIncluded })
	first, _ := x.solver.store.GetOrder(x.ids[0])
	settleReceipt, e := f.backend.Client().TransactionReceipt(ctx, common.HexToHash(first.SettleTxHash))
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range x.ids {
		if !f.call(f.book, "isSpent", common.HexToHash(id))[0].(bool) {
			t.Fatal("selected order was not settled")
		}
	}
	for id, c := range candidates {
		found := false
		for _, chosen := range x.ids {
			found = found || chosen == id
		}
		if !found && f.call(f.book, "isSpent", c.id)[0].(bool) {
			t.Fatal("unselected escrow was spent")
		}
	}
	summary := map[string]interface{}{"status": "verified", "source_rpc": sourceURL, "destination_rpc": destinationURL, "source_chain_id": 1337, "destination_chain_id": 31339,
		"order_book": f.book.address.Hex(), "verifier": f.verifier.address.Hex(), "committee_registry": f.registry.address.Hex(), "fill_vault": vault.address.Hex(),
		"solver": f.address(7).Hex(), "trained_model": model, "proposer": proposer, "selected_profile": plan.Profile, "selected_orders": len(x.ids), "selected_principal_wei": selectedAmount.String(),
		"offered_orders": len(candidates), "settle_tx": first.SettleTxHash, "settle_gas": settleReceipt.GasUsed, "bls_signers": 5, "n": 6, "q": 4, "f": 1, "transactions": receipts,
		"finality_gate_verified": true, "unselected_escrow_preserved": true, "scope": "controlled local Geth EVM demo; real bytecode and HTTP BLS shares; not public-testnet performance"}
	write("deployment.json", summary)
	t.Logf("trained agent selected %d/%d orders, %s wei; five BLS HTTP shares settled on independent chains", len(x.ids), len(candidates), selectedAmount)
	hold, _ := strconv.Atoi(os.Getenv("DUALPATH_AGENT_KEEPALIVE_SECONDS"))
	if hold > 0 {
		if hold > 7200 {
			hold = 7200
		}
		write("live.json", map[string]interface{}{"pid": os.Getpid(), "expires_at": time.Now().Add(time.Duration(hold) * time.Second).Format(time.RFC3339), "source_rpc": sourceURL, "destination_rpc": destinationURL})
		t.Log(fmt.Sprintf("local RPC demo retained for %d seconds", hold))
		until := time.Now().Add(time.Duration(hold) * time.Second)
		for time.Now().Before(until) {
			time.Sleep(time.Second)
			f.backend.Commit()
			d.backend.Commit()
		}
	}
}
