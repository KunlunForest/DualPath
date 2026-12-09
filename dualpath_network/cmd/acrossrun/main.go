// Command acrossrun measures the Across V3 deposit -> fill path on two local
// interval-mining chains, using the real SpokePool contract bytecode (Across
// contracts v3.0.25, compiled with forge against OpenZeppelin 4.9.6).
//
// The measurement mirrors the DualPath harness so the two numbers are comparable:
//
//	T_exec   = user submits depositV3  ->  the destination block carrying fillV3Relay
//	           is first observed on a newHeads subscription
//	submitMs = deposit mined -> fill transmitted (the relayer's own overhead)
//
// The relayer is a local account that fills as soon as the deposit is confirmed.
// That is the most favourable assumption for Across: it makes the result the
// block-bound lower bound of the path, with zero queueing and zero price risk.
//
// Across settlement is NOT measured here: the relayer is repaid by a UMA-optimistic
// bundle after the challenge window, which this harness does not simulate.
//
// Usage: see Experiment/across_local/run.sh
package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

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

type artifact struct {
	name string
	abi  abi.ABI
	bin  []byte
}

func loadArtifact(dir, name string) (*artifact, error) {
	path := filepath.Join(dir, name+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("artifact %s: %w", path, err)
	}
	var doc struct {
		ABI      json.RawMessage `json:"abi"`
		Bytecode struct {
			Object string `json:"object"`
		} `json:"bytecode"`
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	parsed, err := abi.JSON(strings.NewReader(string(doc.ABI)))
	if err != nil {
		return nil, fmt.Errorf("abi %s: %w", path, err)
	}
	return &artifact{name: name, abi: parsed, bin: common.FromHex(doc.Bytecode.Object)}, nil
}

// ---------------------------------------------------------------- chains

type chain struct {
	name string
	id   *big.Int
	c    *ethclient.Client
}

func (ch *chain) transactor(key *ecdsa.PrivateKey) (*bind.TransactOpts, error) {
	opts, err := bind.NewKeyedTransactorWithChainID(key, ch.id)
	if err != nil {
		return nil, err
	}
	opts.Context = context.Background()
	head, err := ch.c.HeaderByNumber(context.Background(), nil)
	if err == nil && head.BaseFee != nil {
		tip := big.NewInt(1_000_000_000)
		opts.GasFeeCap = new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
		opts.GasTipCap = tip
	}
	return opts, nil
}

func (ch *chain) deploy(key *ecdsa.PrivateKey, art *artifact, args ...interface{}) (common.Address, error) {
	opts, err := ch.transactor(key)
	if err != nil {
		return common.Address{}, err
	}
	addr, tx, _, err := bind.DeployContract(opts, art.abi, art.bin, ch.c, args...)
	if err != nil {
		return common.Address{}, fmt.Errorf("deploy %s on %s: %w", art.name, ch.name, err)
	}
	rec, err := bind.WaitMined(context.Background(), ch.c, tx)
	if err != nil {
		return common.Address{}, fmt.Errorf("wait deploy %s: %w", art.name, err)
	}
	if rec.Status != types.ReceiptStatusSuccessful {
		return common.Address{}, fmt.Errorf("deploy %s reverted on %s", art.name, ch.name)
	}
	return addr, nil
}

func (ch *chain) send(key *ecdsa.PrivateKey, art *artifact, to common.Address, value *big.Int,
	method string, args ...interface{}) (*types.Receipt, error) {
	opts, err := ch.transactor(key)
	if err != nil {
		return nil, err
	}
	if value == nil {
		value = new(big.Int)
	}
	opts.Value = value
	bound := bind.NewBoundContract(to, art.abi, ch.c, ch.c, ch.c)
	tx, err := bound.Transact(opts, method, args...)
	if err != nil {
		return nil, fmt.Errorf("%s on %s: %w", method, ch.name, err)
	}
	rec, err := bind.WaitMined(context.Background(), ch.c, tx)
	if err != nil {
		return nil, fmt.Errorf("wait %s: %w", method, err)
	}
	if rec.Status != types.ReceiptStatusSuccessful {
		return nil, fmt.Errorf("%s reverted on %s (tx %s)", method, ch.name, tx.Hash().Hex())
	}
	return rec, nil
}

// numberOfDeposits reads the SpokePool deposit counter, which is the id the next
// deposit will use (SpokePool assigns `uint32 newDepositId = numberOfDeposits++`).
func (ch *chain) numberOfDeposits(art *artifact, spoke common.Address) (uint32, error) {
	data, err := art.abi.Pack("numberOfDeposits")
	if err != nil {
		return 0, err
	}
	raw, err := ch.c.CallContract(context.Background(), ethereum.CallMsg{To: &spoke, Data: data}, nil)
	if err != nil {
		return 0, fmt.Errorf("numberOfDeposits: %w", err)
	}
	vals, err := art.abi.Unpack("numberOfDeposits", raw)
	if err != nil {
		return 0, fmt.Errorf("unpack numberOfDeposits: %w", err)
	}
	if len(vals) != 1 {
		return 0, fmt.Errorf("numberOfDeposits returned %d values", len(vals))
	}
	id, ok := vals[0].(uint32)
	if !ok {
		return 0, fmt.Errorf("numberOfDeposits type %T", vals[0])
	}
	return id, nil
}

func (ch *chain) fund(ctx context.Context, addr common.Address, wei *big.Int) error {
	var ignored interface{}
	return ch.c.Client().CallContext(ctx, &ignored, "anvil_setBalance", addr, hexutil.EncodeBig(wei))
}

// ---------------------------------------------------------------- relay data

// v3RelayData mirrors V3SpokePoolInterface.V3RelayData; field order matters.
type v3RelayData struct {
	Depositor           common.Address
	Recipient           common.Address
	ExclusiveRelayer    common.Address
	InputToken          common.Address
	OutputToken         common.Address
	InputAmount         *big.Int
	OutputAmount        *big.Int
	OriginChainId       *big.Int
	DepositId           uint32
	FillDeadline        uint32
	ExclusivityDeadline uint32
	Message             []byte
}

// ---------------------------------------------------------------- head clock

type headClock struct {
	mu sync.Mutex
	m  map[uint64]time.Time
}

func watchHeads(ctx context.Context, ch *chain, clk *headClock) error {
	heads := make(chan *types.Header, 128)
	sub, err := ch.c.SubscribeNewHead(ctx, heads)
	if err != nil {
		return err
	}
	go func() {
		defer sub.Unsubscribe()
		for {
			select {
			case <-ctx.Done():
				return
			case h, ok := <-heads:
				if !ok || h == nil || h.Number == nil {
					continue
				}
				clk.mu.Lock()
				clk.m[h.Number.Uint64()] = time.Now()
				clk.mu.Unlock()
			}
		}
	}()
	return nil
}

func (c *headClock) at(block uint64) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.m[block]
	return t, ok
}

// ---------------------------------------------------------------- main

func main() {
	srcURL := flag.String("src", "ws://127.0.0.1:8545", "source chain RPC (websocket)")
	dstURL := flag.String("dst", "ws://127.0.0.1:8546", "destination chain RPC (websocket)")
	srcID := flag.Int64("srcid", 11155111, "source chain id")
	dstID := flag.Int64("dstid", 11155112, "destination chain id")
	artDir := flag.String("artifacts", "Experiment/across_local/artifacts", "foundry artifact directory")
	samples := flag.Int("samples", 20, "number of deposits")
	amountEth := flag.Float64("amount", 0.1, "deposit size in ETH")
	periodMs := flag.Int("periodMs", 2000, "block interval in ms, used to randomise the submission phase")
	relayerDelayMs := flag.Int("relayerDelayMs", 0, "relayer reaction delay after the deposit confirms (the sensitivity parameter)")
	out := flag.String("out", "", "CSV output path")
	quoteBuffer := flag.Uint64("quoteBuffer", 3600, "depositQuoteTimeBuffer seconds")
	fillBuffer := flag.Uint64("fillDeadlineBuffer", 3600, "fillDeadlineBuffer seconds")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srcCl := connect(*srcURL, "source", *srcID)
	dstCl := connect(*dstURL, "destination", *dstID)

	wethArt := mustArtifact(*artDir, "WETH9")
	spokeArt := mustArtifact(*artDir, "Ethereum_SpokePool")
	proxyArt := mustArtifact(*artDir, "ERC1967Proxy")

	// Deterministic accounts: 0 deployer/admin, 1 depositor, 2 relayer, 3 recipient.
	keys := make([]*ecdsa.PrivateKey, 4)
	addrs := make([]common.Address, 4)
	for i := range keys {
		keys[i] = keyFor(i + 1)
		addrs[i] = crypto.PubkeyToAddress(keys[i].PublicKey)
	}
	for _, ch := range []*chain{srcCl, dstCl} {
		for _, a := range addrs {
			if err := ch.fund(ctx, a, new(big.Int).Mul(oneETH, big.NewInt(100))); err != nil {
				fatal("fund %s on %s: %v", a.Hex(), ch.name, err)
			}
		}
	}

	fmt.Println("deploying WETH9 + Ethereum_SpokePool(impl) + ERC1967 proxy on both chains")
	srcWETH := mustDeploy(srcCl, keys[0], wethArt)
	dstWETH := mustDeploy(dstCl, keys[0], wethArt)
	srcImpl := mustDeploy(srcCl, keys[0], spokeArt, srcWETH, uint32(*quoteBuffer), uint32(*fillBuffer))
	dstImpl := mustDeploy(dstCl, keys[0], spokeArt, dstWETH, uint32(*quoteBuffer), uint32(*fillBuffer))
	// The implementation is _disableInitializers()-ed at construction (as in production),
	// so the SpokePool that is actually used is an ERC1967 proxy initialised in the
	// deploy transaction: initialize(uint32 _initialDepositId, address _withdrawalRecipient).
	srcSpoke := mustProxy(srcCl, keys[0], proxyArt, spokeArt, srcImpl, uint32(0), addrs[0])
	dstSpoke := mustProxy(dstCl, keys[0], proxyArt, spokeArt, dstImpl, uint32(0), addrs[0])
	// Deposits are gated per (originToken, destinationChainId) route; enable the one we use.
	mustSend(srcCl, keys[0], spokeArt, srcSpoke, nil, "setEnableRoute",
		srcWETH, new(big.Int).SetUint64(uint64(*dstID)), true)

	amount := new(big.Int).Mul(oneETH, big.NewInt(int64(*amountEth*1e6)))
	amount.Div(amount, big.NewInt(1_000_000))
	mint := new(big.Int).Mul(amount, big.NewInt(int64(*samples+2)))

	// Fund the depositor with WETH on the source chain and the relayer on the destination.
	mustSend(srcCl, keys[1], wethArt, srcWETH, mint, "deposit")
	mustSend(dstCl, keys[2], wethArt, dstWETH, mint, "deposit")
	mustSend(srcCl, keys[1], wethArt, srcWETH, nil, "approve", srcSpoke, mint)
	mustSend(dstCl, keys[2], wethArt, dstWETH, nil, "approve", dstSpoke, mint)

	clk := &headClock{m: map[uint64]time.Time{}}
	if err := watchHeads(ctx, dstCl, clk); err != nil {
		fatal("subscribe destination heads: %v", err)
	}
	if err := watchHeads(ctx, srcCl, &headClock{m: map[uint64]time.Time{}}); err != nil {
		fmt.Printf("warning: source head subscription failed: %v\n", err)
	}
	time.Sleep(1500 * time.Millisecond)

	type sample struct {
		trial       int
		depositID   uint32
		depositTx   string
		depositBlk  uint64
		fillTx      string
		fillBlk     uint64
		exec        float64
		submitMs    int64
		execSource  float64 // deposit submit -> deposit mined
		execTarget  float64 // deposit mined -> fill observed
	}

	var rows []sample
	fmt.Printf("running %d deposits of %s ETH\n", *samples, amount)
	for i := 0; i < *samples; i++ {
		// Same submission-phase policy as the DualPath harness: a random offset inside
		// the block interval, so the measured latency includes a partial first interval
		// and the two protocols are sampled identically.
		half := time.Duration(*periodMs/2) * time.Millisecond
		time.Sleep(half + time.Duration(rand.Int63n(int64(half))))

		depID, err := srcCl.numberOfDeposits(spokeArt, srcSpoke)
		if err != nil {
			fatal("numberOfDeposits: %v", err)
		}
		head, err := srcCl.c.HeaderByNumber(ctx, nil)
		if err != nil {
			fatal("source head: %v", err)
		}
		quoteTs := uint32(head.Time)
		fillDeadline := quoteTs + uint32(*fillBuffer/2)

		t0 := time.Now()
		rec, err := srcCl.send(keys[1], spokeArt, srcSpoke, nil, "depositV3",
			addrs[1],                 // depositor
			addrs[3],                 // recipient
			srcWETH,                  // inputToken
			dstWETH,                  // outputToken
			amount,                   // inputAmount
			amount,                   // outputAmount
			new(big.Int).SetUint64(uint64(*dstID)),
			common.Address{},         // exclusiveRelayer
			quoteTs,                  // quoteTimestamp
			fillDeadline,             // fillDeadline
			uint32(0),                // exclusivityParameter
			[]byte{},                 // message
		)
		if err != nil {
			fatal("depositV3: %v", err)
		}
		depositSeen := time.Now()

		// Relayer reaction delay: how long the relayer takes to notice the deposit and
		// submit the fill. Zero means "observe and act instantly", the lower bound.
		if *relayerDelayMs > 0 {
			time.Sleep(time.Duration(*relayerDelayMs) * time.Millisecond)
		}

		relay := v3RelayData{
			Depositor:        addrs[1],
			Recipient:        addrs[3],
			InputToken:       srcWETH,
			OutputToken:      dstWETH,
			InputAmount:      amount,
			OutputAmount:     amount,
			OriginChainId:    new(big.Int).SetUint64(uint64(*srcID)),
			DepositId:        depID,
			FillDeadline:     fillDeadline,
			Message:          []byte{},
		}
		fillSend := time.Now()
		fillRec, err := dstCl.send(keys[2], spokeArt, dstSpoke, nil, "fillV3Relay",
			relay, new(big.Int).SetUint64(uint64(*srcID)))
		if err != nil {
			fatal("fillV3Relay: %v", err)
		}
		fillBlk := fillRec.BlockNumber.Uint64()
		seen, ok := clk.at(fillBlk)
		if !ok {
			seen = time.Now()
		}

		s := sample{
			trial:      i + 1,
			depositID:  depID,
			depositTx:  rec.TxHash.Hex(),
			depositBlk: rec.BlockNumber.Uint64(),
			fillTx:     fillRec.TxHash.Hex(),
			fillBlk:    fillBlk,
			exec:       seen.Sub(t0).Seconds(),
			submitMs:   fillSend.Sub(depositSeen).Milliseconds(),
			execSource: depositSeen.Sub(t0).Seconds(),
			execTarget: seen.Sub(depositSeen).Seconds(),
		}
		rows = append(rows, s)
		fmt.Printf("  %2d/%d depositId=%d depositBlk=%d fillBlk=%d exec=%.3fs (src %.3f + dst %.3f) relayer_overhead=%dms\n",
			s.trial, *samples, s.depositID, s.depositBlk, s.fillBlk, s.exec, s.execSource, s.execTarget, s.submitMs)
	}

	path := *out
	if path == "" {
		path = filepath.Join("Experiment", "across_local", "results",
			fmt.Sprintf("across_%s.csv", time.Now().Format("20060102T150405")))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fatal("mkdir: %v", err)
	}
	fh, err := os.Create(path)
	if err != nil {
		fatal("create csv: %v", err)
	}
	w := csv.NewWriter(fh)
	_ = w.Write([]string{"trial", "depositId", "depositTx", "depositBlock", "fillTx", "fillBlock",
		"exec_sec", "exec_source_sec", "exec_target_sec", "relayer_overhead_ms", "relayer_delay_ms"})
	var execs, targets []float64
	var overheads []int64
	for _, r := range rows {
		_ = w.Write([]string{strconv.Itoa(r.trial), strconv.Itoa(int(r.depositID)), r.depositTx,
			strconv.FormatUint(r.depositBlk, 10), r.fillTx, strconv.FormatUint(r.fillBlk, 10),
			strconv.FormatFloat(r.exec, 'f', 3, 64),
			strconv.FormatFloat(r.execSource, 'f', 3, 64),
			strconv.FormatFloat(r.execTarget, 'f', 3, 64),
			strconv.FormatInt(r.submitMs, 10), strconv.Itoa(*relayerDelayMs)})
		execs = append(execs, r.exec)
		targets = append(targets, r.execTarget)
		overheads = append(overheads, r.submitMs)
	}
	w.Flush()
	fh.Close()

	sort.Float64s(execs)
	sort.Float64s(targets)
	sort.Slice(overheads, func(i, j int) bool { return overheads[i] < overheads[j] })
	mean := func(v []float64) float64 {
		s := 0.0
		for _, x := range v {
			s += x
		}
		return s / float64(len(v))
	}
	fmt.Printf("\nACROSS exec     mean=%.3fs min=%.3f max=%.3f n=%d\n", mean(execs), execs[0], execs[len(execs)-1], len(execs))
	fmt.Printf("ACROSS deposit->fill (destination side) mean=%.3fs\n", mean(targets))
	fmt.Printf("ACROSS relayer overhead median=%dms max=%dms\n",
		overheads[len(overheads)/2], overheads[len(overheads)-1])
	fmt.Printf("ACROSS csv=%s\n", path)
}

// ---------------------------------------------------------------- helpers

func mustArtifact(dir, name string) *artifact {
	a, err := loadArtifact(dir, name)
	if err != nil {
		fatal("%v", err)
	}
	return a
}

func connect(url, name string, id int64) *chain {
	c, err := ethclient.Dial(url)
	if err != nil {
		fatal("dial %s: %v", name, err)
	}
	got, err := c.ChainID(context.Background())
	if err != nil {
		fatal("%s chain id: %v", name, err)
	}
	if got.Int64() != id {
		fatal("%s chain id %d, expected %d", name, got.Int64(), id)
	}
	return &chain{name: name, id: got, c: c}
}

func mustDeploy(ch *chain, key *ecdsa.PrivateKey, art *artifact, args ...interface{}) common.Address {
	addr, err := ch.deploy(key, art, args...)
	if err != nil {
		fatal("%v", err)
	}
	fmt.Printf("  %s on %s\n", art.name, ch.name)
	return addr
}

// mustProxy deploys an ERC1967 proxy over the implementation and initialises it in the
// same transaction, which is how Across deploys SpokePools in production.
func mustProxy(ch *chain, key *ecdsa.PrivateKey, proxyArt, implArt *artifact,
	impl common.Address, initialDepositId uint32, admin common.Address) common.Address {
	initData, err := implArt.abi.Pack("initialize", initialDepositId, admin)
	if err != nil {
		fatal("pack initialize: %v", err)
	}
	addr, err := ch.deploy(key, proxyArt, impl, initData)
	if err != nil {
		fatal("%v", err)
	}
	fmt.Printf("  SpokePool proxy on %s -> %s\n", ch.name, addr.Hex())
	return addr
}

func mustSend(ch *chain, key *ecdsa.PrivateKey, art *artifact, to common.Address,
	value *big.Int, method string, args ...interface{}) *types.Receipt {
	rec, err := ch.send(key, art, to, value, method, args...)
	if err != nil {
		fatal("%v", err)
	}
	return rec
}

func keyFor(i int) *ecdsa.PrivateKey {
	k, err := crypto.ToECDSA(common.LeftPadBytes(big.NewInt(int64(i)).Bytes(), 32))
	if err != nil {
		fatal("derive key: %v", err)
	}
	return k
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	os.Exit(1)
}

var _ = ethereum.CallMsg{}
