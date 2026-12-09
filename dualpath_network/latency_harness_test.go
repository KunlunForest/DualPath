//go:build latency

package main

// End-to-end latency harness for the authoritative V2 stack.
//
// It talks to two already-running interval-mining chains (anvil) and exercises the
// real node code path: OrderBook / FillVault / CommitteeRegistry / AccountableVerifier
// are deployed, a BFT committee is registered with real BLS proofs of possession, an
// epoch is created, and members+1 DualPathNode instances (committee members plus one
// independent solver) are started in-process on distinct API ports. Orders are created
// at random offsets inside a block interval; the harness records the wall-clock instant
// at which the destination fill and the source settlement are first observed on a new
// head, using a WebSocket newHeads subscription on both chains.
//
// Run through Experiment/latency_v2/run.sh. Environment:
//
//	DLP_REPO_ROOT  repository root (default "..")
//	DLP_SRC_RPC    default ws://127.0.0.1:8545
//	DLP_DST_RPC    default ws://127.0.0.1:8546
//	DLP_SRC_ID     default 31337
//	DLP_DST_ID     default 31338
//	DLP_SAMPLES    default 20
//	DLP_PERIOD_MS  default 2000
//	DLP_MEMBERS    default 6 (quorum = members-2, fault = 1)
//	DLP_OUT        output CSV path

import (
	"context"
	"crypto/ecdsa"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

var oneETH = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)

// ---------------------------------------------------------------- artifacts

type latArtifact struct {
	name string
	abi  abi.ABI
	bin  []byte
}

func latLoad(t *testing.T, root, chain, file string) *latArtifact {
	t.Helper()
	path := filepath.Join(root, chain, "out", file+".sol", file+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("artifact %s: %v", path, err)
	}
	var doc struct {
		ABI      json.RawMessage `json:"abi"`
		Bytecode struct {
			Object string `json:"object"`
		} `json:"bytecode"`
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	parsed, err := abi.JSON(strings.NewReader(string(doc.ABI)))
	if err != nil {
		t.Fatalf("abi %s: %v", path, err)
	}
	return &latArtifact{name: file, abi: parsed, bin: common.FromHex(doc.Bytecode.Object)}
}

type latBound struct {
	addr common.Address
	art  *latArtifact
}

func (b *latBound) eventID(name string) common.Hash { return b.art.abi.Events[name].ID }

// ---------------------------------------------------------------- environment

type latEnv struct {
	t            *testing.T
	src, dst     *ethclient.Client
	srcID, dstID uint64
	srcURL       string
	dstURL       string
	keys         []*ecdsa.PrivateKey
	addrs        []common.Address
	registry     *latBound
	verifier     *latBound
	manager      *latBound
	solvers      *latBound
	book         *latBound
	vault        *latBound
	members      []common.Address
	ikms         [][]byte
	policy       common.Hash
	quorum       uint16
	solverKey    int
	nodes        []*DualPathNode
	nodeDir      string
	// Manual nonce bookkeeping: with interval mining the node does not mine on
	// submission, so bind's PendingNonceAt-based estimate reuses nonces and the
	// transaction is rejected as "replacement transaction underpriced".
	nonceMu sync.Mutex
	nonces  map[string]uint64
}

func latKey(i int) *ecdsa.PrivateKey {
	k, err := crypto.ToECDSA(common.LeftPadBytes(big.NewInt(int64(i+1)).Bytes(), 32))
	if err != nil {
		panic(err)
	}
	return k
}

func (e *latEnv) clients(dst bool) (*ethclient.Client, *big.Int) {
	if dst {
		return e.dst, new(big.Int).SetUint64(e.dstID)
	}
	return e.src, new(big.Int).SetUint64(e.srcID)
}

func (e *latEnv) fund(ctx context.Context, addr common.Address, wei *big.Int) {
	e.t.Helper()
	var ignored interface{}
	for _, c := range []*ethclient.Client{e.src, e.dst} {
		if err := c.Client().CallContext(ctx, &ignored, "anvil_setBalance", addr, hexutil.EncodeBig(wei)); err != nil {
			e.t.Fatalf("anvil_setBalance: %v", err)
		}
	}
}

func (e *latEnv) transactor(keyIdx int, dst bool) *bind.TransactOpts {
	client, chainID := e.clients(dst)
	opts, err := bind.NewKeyedTransactorWithChainID(e.keys[keyIdx], chainID)
	if err != nil {
		e.t.Fatalf("transactor: %v", err)
	}
	opts.Context = context.Background()
	if head, err := client.HeaderByNumber(context.Background(), nil); err == nil && head.BaseFee != nil {
		tip := big.NewInt(1_000_000_000)
		opts.GasFeeCap = new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
		opts.GasTipCap = tip
	}
	// Manual nonce so back-to-back transactions on an interval-mining chain do not collide.
	slot := fmt.Sprintf("%v/%s", dst, opts.From.Hex())
	e.nonceMu.Lock()
	if e.nonces == nil {
		e.nonces = map[string]uint64{}
	}
	nonce, ok := e.nonces[slot]
	if !ok {
		n, err := client.PendingNonceAt(context.Background(), opts.From)
		if err != nil {
			e.nonceMu.Unlock()
			e.t.Fatalf("pending nonce: %v", err)
		}
		nonce = n
	}
	e.nonces[slot] = nonce + 1
	e.nonceMu.Unlock()
	opts.Nonce = new(big.Int).SetUint64(nonce)
	return opts
}

func (e *latEnv) deploy(dst bool, keyIdx int, contract *latBound, args ...interface{}) *latBound {
	e.t.Helper()
	client, _ := e.clients(dst)
	addr, tx, _, err := bind.DeployContract(e.transactor(keyIdx, dst), contract.art.abi, contract.art.bin, client, args...)
	if err != nil {
		e.t.Fatalf("deploy %s: %v", contract.art.name, err)
	}
	rec, err := bind.WaitMined(context.Background(), client, tx)
	if err != nil {
		e.t.Fatalf("deploy wait %s: %v", contract.art.name, err)
	}
	if rec.Status != types.ReceiptStatusSuccessful {
		e.t.Fatalf("deploy %s reverted", contract.art.name)
	}
	return &latBound{addr: addr, art: contract.art}
}

func (e *latEnv) bound(dst bool, contract *latBound) *bind.BoundContract {
	client, _ := e.clients(dst)
	return bind.NewBoundContract(contract.addr, contract.art.abi, client, client, client)
}

func (e *latEnv) send(dst bool, keyIdx int, contract *latBound, value *big.Int, method string, args ...interface{}) *types.Receipt {
	e.t.Helper()
	client, _ := e.clients(dst)
	if value == nil {
		value = new(big.Int)
	}
	opts := e.transactor(keyIdx, dst)
	opts.Value = value
	tx, err := e.bound(dst, contract).Transact(opts, method, args...)
	if err != nil {
		e.t.Fatalf("transact %s: %v", method, err)
	}
	rec, err := bind.WaitMined(context.Background(), client, tx)
	if err != nil {
		e.t.Fatalf("wait %s: %v", method, err)
	}
	if rec.Status != types.ReceiptStatusSuccessful {
		e.t.Fatalf("%s reverted (%s)", method, tx.Hash().Hex())
	}
	return rec
}

func (e *latEnv) static(src bool, contract *latBound, method string, args ...interface{}) []interface{} {
	e.t.Helper()
	client, _ := e.clients(!src)
	data, err := contract.art.abi.Pack(method, args...)
	if err != nil {
		e.t.Fatalf("pack call %s: %v", method, err)
	}
	raw, err := client.CallContract(context.Background(), ethereum.CallMsg{To: &contract.addr, Data: data}, nil)
	if err != nil {
		e.t.Fatalf("call %s: %v", method, err)
	}
	out, err := contract.art.abi.Unpack(method, raw)
	if err != nil {
		e.t.Fatalf("unpack %s: %v", method, err)
	}
	return out
}

func latHTTPOK(url string) bool {
	c := &http.Client{Timeout: 700 * time.Millisecond}
	resp, err := c.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode == 200 && strings.Contains(string(body), "ok")
}

// ---------------------------------------------------------------- setup

func latSetup(t *testing.T) *latEnv {
	t.Helper()
	ctx := context.Background()
	root := envOr("DLP_REPO_ROOT", "..")
	srcURL := envOr("DLP_SRC_RPC", "ws://127.0.0.1:8545")
	dstURL := envOr("DLP_DST_RPC", "ws://127.0.0.1:8546")
	srcID := uint64(envInt("DLP_SRC_ID", 31337))
	dstID := uint64(envInt("DLP_DST_ID", 31338))
	members := envInt("DLP_MEMBERS", 6)

	e := &latEnv{t: t, srcURL: srcURL, dstURL: dstURL, srcID: srcID, dstID: dstID}
	e.quorum = uint16(members - 2)
	e.solverKey = members + 1

	InitLogger("warn")

	var err error
	if e.src, err = ethclient.Dial(srcURL); err != nil {
		t.Fatalf("dial source: %v", err)
	}
	if e.dst, err = ethclient.Dial(dstURL); err != nil {
		t.Fatalf("dial destination: %v", err)
	}
	t.Cleanup(func() { e.src.Close(); e.dst.Close() })

	for name, pair := range map[string]struct {
		c  *ethclient.Client
		id uint64
	}{"source": {e.src, srcID}, "destination": {e.dst, dstID}} {
		got, err := pair.c.ChainID(ctx)
		if err != nil {
			t.Fatalf("%s chain id: %v", name, err)
		}
		if got.Uint64() != pair.id {
			t.Fatalf("%s chain id %d, harness expects %d", name, got.Uint64(), pair.id)
		}
	}

	for i := 0; i <= members+2; i++ {
		k := latKey(i)
		e.keys = append(e.keys, k)
		e.addrs = append(e.addrs, crypto.PubkeyToAddress(k.PublicKey))
	}
	for i := range e.keys {
		e.fund(ctx, e.addrs[i], new(big.Int).Mul(oneETH, big.NewInt(10_000)))
	}

	e.registry = &latBound{art: latLoad(t, root, "sourcechain", "CommitteeRegistry")}
	e.verifier = &latBound{art: latLoad(t, root, "sourcechain", "AccountableVerifier")}
	e.manager = &latBound{art: latLoad(t, root, "sourcechain", "AccountabilityManager")}
	e.solvers = &latBound{art: latLoad(t, root, "sourcechain", "SolverRegistry")}
	e.book = &latBound{art: latLoad(t, root, "sourcechain", "OrderBook")}
	e.vault = &latBound{art: latLoad(t, root, "destinationchain", "FillVault")}

	// --- committee stack on the source chain
	e.registry = e.deploy(false, 0, e.registry, oneETH, big.NewInt(3600))
	e.verifier = e.deploy(false, 0, e.verifier, e.registry.addr)
	e.manager = e.deploy(false, 0, e.manager, e.verifier.addr)
	e.send(false, 0, e.registry, nil, "bind", e.verifier.addr, e.manager.addr)

	for i := 1; i <= members; i++ {
		ikm := crypto.Keccak256(common.LeftPadBytes(big.NewInt(int64(i)).Bytes(), 32))
		pk, err := bls.PublicKey(ikm)
		if err != nil {
			t.Fatalf("bls pubkey: %v", err)
		}
		encoded, _ := bls.PublicKeyEIP(pk)
		pop, _ := bls.Possession(ikm)
		popEIP, _ := bls.SignatureEIP(pop)
		digest := e.static(true, e.registry, "registrationDigest", e.addrs[i], encoded)[0].([32]byte)
		binding, _ := bls.Sign(ikm, digest[:])
		bindingEIP, _ := bls.SignatureEIP(binding)
		e.send(false, i, e.registry, oneETH, "register", encoded, popEIP, bindingEIP)
		e.ikms = append(e.ikms, ikm)
		e.members = append(e.members, e.addrs[i])
	}

	// --- solver registry, order book, routes
	e.solvers = e.deploy(false, 0, e.solvers, big.NewInt(1000), big.NewInt(3600), big.NewInt(10))
	e.book = e.deploy(false, 0, e.book, e.verifier.addr, big.NewInt(100), big.NewInt(0), big.NewInt(0), big.NewInt(0))
	// The destination vault must exist before the source verifier can pin the route.
	e.vault = e.deploy(true, 0, e.vault)
	e.send(true, 0, e.vault, nil, "bindRoute", big.NewInt(int64(srcID)), e.book.addr, common.Address{}, common.Address{})
	e.send(false, 0, e.solvers, nil, "setOrderBook", e.book.addr)
	e.send(false, 0, e.verifier, nil, "bindOrderBook", e.book.addr)
	e.send(false, 0, e.verifier, nil, "setRoute", big.NewInt(int64(dstID)), common.Address{}, e.vault.addr, common.Address{})

	e.send(false, e.solverKey, e.solvers, new(big.Int).Mul(oneETH, big.NewInt(100)), "register",
		[]*big.Int{big.NewInt(int64(dstID))}, []*big.Int{new(big.Int).Mul(oneETH, big.NewInt(100))})

	// --- node configs
	e.nodeDir = t.TempDir()
	base := DualPathNodeConfig{
		MinProfitWei: "0",
		MaxAmountWei: oneETH.String(),
		DiscountBps:  0,
		SourceChain: ChainConfig{
			ChainID: srcID, Name: "source", RpcURL: srcURL, DeploymentBlock: 0,
			Finality:     FinalityPolicy{Mode: "confirmations", Confirmations: 1},
			HighRiskConf: 1, MediumRiskConf: 1, LowRiskConf: 1,
			MaxGasGwei: 1000,
		},
		DestinationChains: []ChainConfig{{
			ChainID: dstID, Name: "destination", RpcURL: dstURL, DeploymentBlock: 0,
			Finality: FinalityPolicy{Mode: "confirmations", Confirmations: 1},
		}},
		Committee:       &CommitteeConfig{Scheme: "bls"},
		SettlementBatch: &SettlementBatchConfig{Disabled: true},
		SolverSelection: &SolverSelectionConfig{Enabled: true, ClaimWindowMs: 400},
		Threshold:       uint64(e.quorum) + 1,
	}
	base.Contracts.OrderBook = e.book.addr.Hex()
	base.Contracts.SolverRegistry = e.solvers.addr.Hex()
	base.Contracts.Verifier = e.verifier.addr.Hex()
	base.Contracts.FillVaults = map[uint64]string{dstID: e.vault.addr.Hex()}
	policy, err := base.FinalityPolicyHash()
	if err != nil {
		t.Fatalf("policy hash: %v", err)
	}
	e.policy = policy
	e.send(false, 0, e.registry, nil, "createEpoch", e.members, e.quorum, uint16(1), policy)

	total := members + 1
	portOf := func(node int) int { return 9180 + node }
	keyOf := func(node int) int {
		if node < members {
			return node + 1
		}
		return e.solverKey
	}

	var nodes []*DualPathNode
	for node := 0; node < total; node++ {
		cfg := base
		idx := keyOf(node)
		cfg.NodeID = fmt.Sprintf("node-%d", node)
		cfg.PrivateKey = hexutil.Encode(crypto.FromECDSA(e.keys[idx]))
		cfg.DBPath = filepath.Join(e.nodeDir, fmt.Sprintf("node-%d.db", node))
		cfg.APIPort = portOf(node)
		cfg.Committee = &CommitteeConfig{Scheme: "bls"}
		if node < members {
			envName := fmt.Sprintf("DLP_IKM_%d", node)
			if err := os.Setenv(envName, "0x"+hex.EncodeToString(e.ikms[node])); err != nil {
				t.Fatalf("setenv: %v", err)
			}
			cfg.Committee.BLSKeyEnv = envName
		}
		for other := 0; other < total; other++ {
			if other == node {
				continue
			}
			peer := PeerNode{
				Address: e.addrs[keyOf(other)].Hex(),
				URL:     fmt.Sprintf("http://127.0.0.1:%d", portOf(other)),
			}
			if other < members {
				peer.ValidatorIndex = uint64(other + 1)
			}
			cfg.Peers = append(cfg.Peers, peer)
		}
		if raw, err := json.MarshalIndent(cfg, "", "  "); err == nil {
			_ = os.WriteFile(filepath.Join(e.nodeDir, cfg.NodeID+".json"), raw, 0o644)
		}
		n, err := NewDualPathNode(cfg)
		if err != nil {
			t.Fatalf("create node %s: %v", cfg.NodeID, err)
		}
		if err := n.Start(); err != nil {
			t.Fatalf("start node %s: %v", cfg.NodeID, err)
		}
		nodes = append(nodes, n)
	}
	e.nodes = nodes
	t.Cleanup(func() {
		for _, n := range nodes {
			n.Stop()
		}
	})

	for node := 0; node < total; node++ {
		deadline := time.Now().Add(40 * time.Second)
		for time.Now().Before(deadline) && !latHTTPOK(fmt.Sprintf("http://127.0.0.1:%d/v1/health", portOf(node))) {
			time.Sleep(100 * time.Millisecond)
		}
	}
	// Let the engines finish their first indexer pass and register the solver endpoint.
	time.Sleep(4 * time.Second)
	return e
}

// ---------------------------------------------------------------- measurement

type latSample struct {
	Trial       int
	OrderID     string
	CreateTx    string
	CreateBlock uint64
	FillTx      string
	FillBlock   uint64
	SettleTx    string
	SettleBlock uint64
	ExecSec     float64
	SettleSec   float64
	T0          time.Time
}

type latWatchHit struct {
	orderID string
	tx      common.Hash
	block   uint64
	seen    time.Time
}

func latWatch(t *testing.T, client *ethclient.Client, address common.Address, topic common.Hash,
	onHit func(latWatchHit)) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	heads := make(chan *types.Header, 128)
	sub, err := client.SubscribeNewHead(ctx, heads)
	if err != nil {
		t.Fatalf("subscribe new heads: %v", err)
	}
	var last uint64
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case h, ok := <-heads:
				if !ok {
					return
				}
				if h == nil || h.Number == nil {
					continue
				}
				now := time.Now()
				hi := h.Number.Uint64()
				if last == 0 || hi < last {
					last = hi
					continue
				}
				logs, err := client.FilterLogs(context.Background(), ethereum.FilterQuery{
					FromBlock: new(big.Int).SetUint64(last),
					ToBlock:   new(big.Int).SetUint64(hi),
					Addresses: []common.Address{address},
					Topics:    [][]common.Hash{{topic}},
				})
				if err == nil {
					for _, l := range logs {
						if len(l.Topics) < 2 {
							continue
						}
						onHit(latWatchHit{orderID: l.Topics[1].Hex(), tx: l.TxHash, block: hi, seen: now})
					}
				}
				last = hi + 1
			}
		}
	}()
	return func() { sub.Unsubscribe(); cancel() }
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return d
}

func latStats(values []float64) (mean, sd, p50, p95, mn, mx float64) {
	if len(values) == 0 {
		return
	}
	v := append([]float64(nil), values...)
	sort.Float64s(v)
	mn, mx = v[0], v[len(v)-1]
	for _, x := range v {
		mean += x
	}
	mean /= float64(len(v))
	for _, x := range v {
		sd += (x - mean) * (x - mean)
	}
	if len(v) > 1 {
		sd = mathSqrt(sd / float64(len(v)-1))
	}
	at := func(p float64) float64 {
		i := int(p*float64(len(v)-1) + 0.5)
		if i < 0 {
			i = 0
		}
		if i >= len(v) {
			i = len(v) - 1
		}
		return v[i]
	}
	p50, p95 = at(0.50), at(0.95)
	return
}

func mathSqrt(f float64) float64 {
	if f <= 0 {
		return 0
	}
	x := f
	for i := 0; i < 60; i++ {
		x = 0.5 * (x + f/x)
	}
	return x
}

// ---------------------------------------------------------------- the run

func TestLatencyRun(t *testing.T) {
	samples := envInt("DLP_SAMPLES", 20)
	periodMS := envInt("DLP_PERIOD_MS", 2000)
	period := time.Duration(periodMS) * time.Millisecond
	amount := new(big.Int).Div(new(big.Int).Mul(oneETH, big.NewInt(1)), big.NewInt(10)) // 0.1 ETH

	e := latSetup(t)
	ctx := context.Background()

	mu := make(chan struct{}, 1)
	mu <- struct{}{}
	pending := map[string]*latSample{}
	// A fill can be observed on the destination chain before this loop has registered the
	// order id (the create receipt is fetched after the block is mined). Buffer such hits
	// and replay them when the sample is inserted, otherwise ~40 % of samples lose T_exec.
	deferred := map[string]latWatchHit{}

	execHit := func(h latWatchHit) {
		<-mu
		defer func() { mu <- struct{}{} }()
		if x, ok := pending[h.orderID]; ok {
			if x.FillTx == "" {
				x.FillTx = h.tx.Hex()
				x.FillBlock = h.block
				x.ExecSec = h.seen.Sub(x.T0).Seconds()
			}
			return
		}
		if _, seen := deferred[h.orderID]; !seen {
			deferred[h.orderID] = h
		}
	}
	settleHit := func(h latWatchHit) {
		<-mu
		defer func() { mu <- struct{}{} }()
		if x, ok := pending[h.orderID]; ok && x.SettleTx == "" {
			x.SettleTx = h.tx.Hex()
			x.SettleBlock = h.block
			x.SettleSec = h.seen.Sub(x.T0).Seconds()
		}
	}

	stopDst := latWatch(t, e.dst, e.vault.addr, e.vault.eventID("OrderFilled"), execHit)
	defer stopDst()
	stopSrc := latWatch(t, e.src, e.book.addr, e.book.eventID("OrderSettled"), settleHit)
	defer stopSrc()

	recipient := common.BytesToHash(crypto.PubkeyToAddress(e.keys[e.solverKey+1].PublicKey).Bytes())

	for i := 0; i < samples; i++ {
		// Random offset inside the block interval, so submissions are not phase-locked.
		time.Sleep(period/2 + time.Duration(rand.Int63n(int64(period/2))))
		head, err := e.src.HeaderByNumber(ctx, nil)
		if err != nil {
			t.Fatalf("head: %v", err)
		}
		deadline := new(big.Int).SetUint64(head.Time + 1800)
		salt := big.NewInt(time.Now().UnixNano() + int64(i))
		opts := e.transactor(0, false)
		opts.Value = amount
		t0 := time.Now()
		tx, err := e.bound(false, e.book).Transact(opts, "createOrderETH",
			new(big.Int).SetUint64(e.dstID), recipient, deadline, salt)
		if err != nil {
			t.Fatalf("create order: %v", err)
		}
		rec, err := bind.WaitMined(ctx, e.src, tx)
		if err != nil {
			t.Fatalf("create receipt: %v", err)
		}
		var orderID string
		for _, l := range rec.Logs {
			if l.Address == e.book.addr && len(l.Topics) > 1 && l.Topics[0] == e.book.eventID("OrderLocked") {
				orderID = l.Topics[1].Hex()
			}
		}
		if orderID == "" {
			t.Fatalf("no OrderLocked event in %s", tx.Hash().Hex())
		}
		<-mu
		sample := &latSample{Trial: i + 1, OrderID: orderID, CreateTx: tx.Hash().Hex(),
			CreateBlock: rec.BlockNumber.Uint64(), T0: t0}
		pending[orderID] = sample
		if h, ok := deferred[orderID]; ok {
			delete(deferred, orderID)
			sample.FillTx = h.tx.Hex()
			sample.FillBlock = h.block
			sample.ExecSec = h.seen.Sub(t0).Seconds()
		}
		mu <- struct{}{}
		t.Logf("order %2d/%d %s in block %d", i+1, samples, orderID[:12], rec.BlockNumber.Uint64())
	}

	waitUntil := time.Now().Add(time.Duration(samples*3+60) * time.Second)
	for time.Now().Before(waitUntil) {
		done, total := 0, 0
		<-mu
		for _, x := range pending {
			total++
			if x.SettleTx != "" {
				done++
			}
		}
		mu <- struct{}{}
		if done == total && total > 0 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}

	out := envOr("DLP_OUT", filepath.Join("results", fmt.Sprintf("latency_v2_%s.csv", time.Now().Format("20060102T150405"))))
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatalf("mkdir results: %v", err)
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatalf("create csv: %v", err)
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"trial", "orderId", "t0_unix_ms", "createTx", "createBlock", "fillBlock", "settleBlock", "exec_sec", "settle_sec", "status"})

	ordered := make([]*latSample, 0, len(pending))
	for _, x := range pending {
		ordered = append(ordered, x)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Trial < ordered[j].Trial })

	var execs, settles []float64
	initiated, settled := 0, 0
	for _, x := range ordered {
		initiated++
		status := "settled"
		switch {
		case x.FillTx == "":
			status = "fill_timeout"
		case x.SettleTx == "":
			status = "settle_timeout"
		}
		execStr, settleStr := "", ""
		if x.FillTx != "" {
			execStr = strconv.FormatFloat(x.ExecSec, 'f', 3, 64)
			execs = append(execs, x.ExecSec)
		}
		if x.SettleTx != "" {
			settleStr = strconv.FormatFloat(x.SettleSec, 'f', 3, 64)
			settles = append(settles, x.SettleSec)
			settled++
		}
		_ = w.Write([]string{strconv.Itoa(x.Trial), x.OrderID, strconv.FormatInt(x.T0.UnixMilli(), 10),
			x.CreateTx, strconv.FormatUint(x.CreateBlock, 10), strconv.FormatUint(x.FillBlock, 10),
			strconv.FormatUint(x.SettleBlock, 10), execStr, settleStr, status})
	}
	w.Flush()
	f.Close()

	em, es, ep50, ep95, emin, emax := latStats(execs)
	sm, ss, sp50, sp95, smin, smax := latStats(settles)
	interval := float64(periodMS) / 1000.0
	summary := map[string]interface{}{
		"generatedAt":        time.Now().Format(time.RFC3339),
		"blockPeriodMs":      periodMS,
		"sourceChainId":      e.srcID,
		"destinationChainId": e.dstID,
		"committee": map[string]interface{}{
			"members": len(e.members), "quorum": e.quorum, "fault": 1, "scheme": "bls",
			"settlementSignaturesRequired": uint64(e.quorum) + 1,
			"finalityPolicy":               "confirmations=1",
		},
		"settlementBatch": "disabled (one certificate per order)",
		"addresses": map[string]string{
			"orderBook": e.book.addr.Hex(), "solverRegistry": e.solvers.addr.Hex(),
			"committeeRegistry": e.registry.addr.Hex(), "accountableVerifier": e.verifier.addr.Hex(),
			"fillVault": e.vault.addr.Hex(), "epochPolicyHash": e.policy.Hex(),
		},
		"orderAmountWei": amount.String(),
		"requested":      initiated,
		"settled":        settled,
		"exec": map[string]float64{"mean": em, "sd": es, "p50": ep50, "p95": ep95, "min": emin, "max": emax,
			"meanIntervals": em / interval},
		"settle": map[string]float64{"mean": sm, "sd": ss, "p50": sp50, "p95": sp95, "min": smin, "max": smax,
			"meanIntervals": sm / interval},
	}
	raw, _ := json.MarshalIndent(summary, "", "  ")
	_ = os.WriteFile(strings.TrimSuffix(out, ".csv")+"_summary.json", raw, 0o644)

	fmt.Printf("RESULT exec    mean=%.3fs sd=%.3fs min=%.2f max=%.2f (%.2f intervals) n=%d\n",
		em, es, emin, emax, em/interval, len(execs))
	fmt.Printf("RESULT settle  mean=%.3fs sd=%.3fs min=%.2f max=%.2f (%.2f intervals) n=%d\n",
		sm, ss, smin, smax, sm/interval, len(settles))
	fmt.Printf("RESULT initiated=%d settled=%d\n", initiated, settled)
	fmt.Printf("RESULT csv=%s\n", out)
	if settled == 0 {
		t.Fatalf("no order settled: check node logs above")
	}
}
