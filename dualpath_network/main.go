package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// DualPathNode is the merged dualpath node.
// It runs both engines in a single process with shared event indexing and database.
// Settlement proofs use gossip + threshold signatures — no HotStuff dependency.
type DualPathNode struct {
	cfg          DualPathNodeConfig
	store        *Store
	fromAddr     common.Address
	validatorSet map[string]uint64 // address → index

	// Shared chain clients
	sourceClient       *ethclient.Client
	destinationClients map[uint64]*ethclient.Client

	// Engines
	solver    *SolverEngine
	validator *ValidatorEngine

	// Lifecycle
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func main() {
	configPath := flag.String("config", "config.json", "path to config file")
	logLevel := flag.String("log", "info", "log level: debug, info, warn, error")
	printPolicy := flag.Bool("print-policy", false, "print canonical finality policy hash without connecting or signing")
	flag.Parse()

	InitLogger(*logLevel)

	data, err := os.ReadFile(*configPath)
	if err != nil {
		slog.Error("read config", "path", *configPath, "error", err)
		os.Exit(1)
	}

	// Support multi-node single-process mode
	var multi struct {
		Nodes []DualPathNodeConfig `json:"nodes"`
	}
	if err := json.Unmarshal(data, &multi); err == nil && len(multi.Nodes) > 0 {
		if *printPolicy {
			for _, c := range multi.Nodes {
				h, e := c.FinalityPolicyHash()
				if e != nil {
					panic(e)
				}
				fmt.Println(c.NodeID, h.Hex())
			}
			return
		}
		runMulti(multi.Nodes)
		return
	}

	var cfg DualPathNodeConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		slog.Error("parse config", "error", err)
		os.Exit(1)
	}
	if *printPolicy {
		h, e := cfg.FinalityPolicyHash()
		if e != nil {
			panic(e)
		}
		fmt.Println(h.Hex())
		return
	}
	runSingle(cfg)
}

func runSingle(cfg DualPathNodeConfig) {
	sv, err := NewDualPathNode(cfg)
	if err != nil {
		slog.Error("create dualpath node", "id", cfg.NodeID, "error", err)
		os.Exit(1)
	}
	if err := sv.Start(); err != nil {
		slog.Error("start dualpath node", "id", cfg.NodeID, "error", err)
		os.Exit(1)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	slog.Info("received signal, shutting down", "signal", sig.String())
	sv.Stop()
	fmt.Println("Solver-Validator stopped.")
}

func runMulti(nodes []DualPathNodeConfig) {
	var instances []*DualPathNode
	var wg sync.WaitGroup

	for _, cfg := range nodes {
		sv, err := NewDualPathNode(cfg)
		if err != nil {
			slog.Error("create dualpath node", "id", cfg.NodeID, "error", err)
			continue
		}
		if err := sv.Start(); err != nil {
			slog.Error("start dualpath node", "id", cfg.NodeID, "error", err)
			continue
		}
		instances = append(instances, sv)
	}

	slog.Info("all dualpath nodes started", "count", len(instances))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	slog.Info("received signal, shutting down", "signal", sig.String())

	for _, sv := range instances {
		wg.Add(1)
		go func(s *DualPathNode) {
			defer wg.Done()
			s.Stop()
		}(sv)
	}
	wg.Wait()
	fmt.Println("All dualpath nodes stopped.")
}

// ========== Constructor ==========

func NewDualPathNode(cfg DualPathNodeConfig) (*DualPathNode, error) {
	if cfg.PrivateKey == "" && cfg.PrivateKeyEnv != "" {
		cfg.PrivateKey = os.Getenv(cfg.PrivateKeyEnv)
	}
	// Parse private key
	pk, err := crypto.HexToECDSA(strings.TrimPrefix(cfg.PrivateKey, "0x"))
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	fromAddr := crypto.PubkeyToAddress(pk.PublicKey)

	// Source chain client
	srcClient, err := ethclient.Dial(cfg.SourceChain.RpcURL)
	if err != nil {
		return nil, fmt.Errorf("connect source chain %s: %w", cfg.SourceChain.RpcURL, err)
	}

	actualID, err := srcClient.ChainID(context.Background())
	if err != nil || !actualID.IsUint64() || actualID.Uint64() != cfg.SourceChain.ChainID {
		srcClient.Close()
		return nil, fmt.Errorf("source RPC chain ID mismatch: %v", err)
	}
	if _, err := cfg.FinalityPolicyHash(); err != nil {
		srcClient.Close()
		return nil, err
	}
	if cfg.Committee == nil {
		srcClient.Close()
		return nil, fmt.Errorf("committee configuration required: the V2 certificate path is the only settlement path")
	}
	if err := validateDeploymentBlock(context.Background(), srcClient, common.HexToAddress(cfg.Contracts.OrderBook), cfg.SourceChain.DeploymentBlock); err != nil {
		srcClient.Close()
		return nil, err
	}
	// Contract bindings (source chain)
	orderBook, err := NewOrderBook(cfg.Contracts.OrderBook, srcClient)
	if err != nil {
		return nil, fmt.Errorf("bind OrderBook: %w", err)
	}
	registry, err := NewSolverRegistry(cfg.Contracts.SolverRegistry, srcClient)
	if err != nil {
		return nil, fmt.Errorf("bind SolverRegistry: %w", err)
	}

	// Destination chain clients + FillVault bindings
	destinationClients := make(map[uint64]*ethclient.Client)
	fillVaults := make(map[uint64]*FillVaultContract)
	for _, tc := range cfg.DestinationChains {
		client, err := ethclient.Dial(tc.RpcURL)
		if err != nil {
			return nil, fmt.Errorf("connect destination chain %d (%s): %w", tc.ChainID, tc.RpcURL, err)
		}
		actualID, err := client.ChainID(context.Background())
		if err != nil || !actualID.IsUint64() || actualID.Uint64() != tc.ChainID {
			client.Close()
			return nil, fmt.Errorf("destination RPC chain ID mismatch: %v", err)
		}
		destinationClients[tc.ChainID] = client

		fpAddr, ok := cfg.Contracts.FillVaults[tc.ChainID]
		if !ok {
			return nil, fmt.Errorf("no FillVault address for chain %d", tc.ChainID)
		}
		if err := validateDeploymentBlock(context.Background(), client, common.HexToAddress(fpAddr), tc.DeploymentBlock); err != nil {
			client.Close()
			return nil, err
		}
		fp, err := NewFillVault(fpAddr, client)
		if err != nil {
			return nil, fmt.Errorf("bind FillVault chain %d: %w", tc.ChainID, err)
		}
		fillVaults[tc.ChainID] = fp
	}

	// Unified SQLite store
	store, err := InitStore(cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("init store: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Build validator set
	validatorSet := make(map[string]uint64)
	validatorSet[strings.ToLower(fromAddr.Hex())] = 1
	for _, p := range cfg.Peers {
		if p.ValidatorIndex > 0 {
			validatorSet[strings.ToLower(p.Address)] = p.ValidatorIndex
		}
	}

	sv := &DualPathNode{
		cfg:                cfg,
		store:              store,
		fromAddr:           fromAddr,
		validatorSet:       validatorSet,
		sourceClient:       srcClient,
		destinationClients: destinationClients,
		ctx:                ctx,
		cancel:             cancel,
	}

	// Create solver engine
	sv.solver = NewSolverEngine(
		cfg, store, srcClient, destinationClients,
		orderBook, fillVaults, registry,
		pk, fromAddr, ctx,
	)

	// Create validator engine
	sv.validator, err = NewValidatorEngine(
		cfg, store, srcClient, destinationClients,
		orderBook, registry, fillVaults,
		pk, fromAddr, ctx,
	)
	if err != nil {
		return nil, fmt.Errorf("create validator engine: %w", err)
	}

	sv.solver.validator = sv.validator

	// Wire callbacks: validator → solver (settlement proof delivery)
	sv.validator.SetSettlementProofCallback(sv.solver.OnSettlementProofReady)

	// Wire callback: validator → solver (selection notification)
	sv.validator.SetSolverAssignedCallback(sv.solver.OnSolverAssigned)

	// Wire callback: solver → p2p (claim gossip)
	sv.solver.SetBroadcastClaimFn(sv.broadcastClaim)

	// Wire callback: validator → dualpath node (fast path P2P outbound)

	// Wire consensus tracker (reputation system)

	// Wire local endpoint cache: gives ValidatorEngine immediate access to this node's
	// solver endpoint without waiting for the on-chain registration TX to confirm (~12s).
	sv.validator.SetLocalEndpointFn(sv.solver.GetEndpoint)

	return sv, nil
}

// ========== Start ==========

func (sv *DualPathNode) Start() error {
	sv.wg.Add(1)
	go func() { defer sv.wg.Done(); sv.solver.reconcileLoop() }()
	slog.Info("dualpath node starting",
		"id", sv.cfg.NodeID,
		"address", sv.fromAddr.Hex(),
	)

	// Start solver engine (recovers stuck orders, starts worker)
	sv.solver.RecoverAndStart()

	// Start validator engine (event indexing, matching, settlement, fast path)
	if err := sv.validator.Start(); err != nil {
		return fmt.Errorf("start validator engine: %w", err)
	}

	// Start event indexing — shared: events read once, distributed to both engines
	sv.wg.Add(1)
	go sv.indexSourceEvents()

	// Start HTTP API (P2P + health)
	if sv.cfg.APIPort > 0 {
		sv.wg.Add(1)
		go sv.startAPI()
	}

	slog.Info("dualpath node started",
		"id", sv.cfg.NodeID,
	)
	return nil
}

func (sv *DualPathNode) Stop() {
	slog.Info("dualpath node stopping", "id", sv.cfg.NodeID)
	sv.cancel()
	sv.validator.Stop()
	sv.solver.stopSettlement()
	sv.wg.Wait()
	sv.sourceClient.Close()
	for _, c := range sv.destinationClients {
		c.Close()
	}
	sv.store.Close()
	slog.Info("dualpath node stopped", "id", sv.cfg.NodeID)
}

// ========== Shared Event Indexing ==========

// indexSourceEvents polls the source chain for OrderLocked events and distributes
// them to both the solver engine and validator engine.
func (sv *DualPathNode) indexSourceEvents() {
	defer sv.wg.Done()

	// 2026-10-14 latency fix: this is THE dominant lock-detection path for T_exec.
	// It used to poll every 2 s, which set a hard ~1-2 s floor on lock detection.
	// Subscribe to new heads instead (falls back to 2 s polling when the RPC
	// endpoint is HTTP-only and does not support subscriptions).
	heads, stop := headEvents(sv.ctx, sv.sourceClient, 2*time.Second)
	defer stop()

	for {
		select {
		case <-sv.ctx.Done():
			return
		case _, ok := <-heads:
			if !ok {
				return
			}
			sv.pollSourceOrderLocked()
		}
	}
}

func (sv *DualPathNode) pollSourceOrderLocked() {
	err := scanCanonical(sv.ctx, sv.store, sv.sourceClient, sv.cfg.SourceChain, sv.solver.orderBook.Address(), sv.solver.orderBook.ABI().Events["OrderLocked"].ID,
		func(l types.Log) (observedEvent, error) {
			ev, err := ParseOrderLocked(sv.solver.orderBook.ABI(), l)
			if err != nil {
				return observedEvent{}, err
			}
			// 2026-11-23 stateless: the event carries every order term, so this is the
			// authoritative record of the order; there is no on-chain order to compare
			// it against, and a settlement that disagrees with it cannot be built.
			now := time.Now().Unix()
			order := &StoredOrder{
				OrderID:          ev.OrderID,
				User:             ev.User,
				Token:            ev.Token,
				Amount:           ev.Amount.String(),
				Fee:              ev.Fee.String(),
				DestinationChain: ev.DestinationChain,
				Recipient:        ev.Recipient,
				Status:           StatusPending,
				SourceTxHash:     ev.TxHash,
				SourceBlock:      ev.BlockNum,
				CreatedAt:        now,
				Timeout:          int64(ev.Deadline),
				Salt:             ev.Salt.String(),
				Epoch:            ev.Epoch,
			}
			lock := &StoredLock{
				OrderID:          ev.OrderID,
				User:             ev.User,
				Amount:           order.Amount,
				DestinationChain: ev.DestinationChain,
				Recipient:        ev.Recipient,
				SourceTxHash:     ev.TxHash,
				SourceBlock:      ev.BlockNum,
				CreatedAt:        now,
				Token:            ev.Token,
				Fee:              order.Fee,
				Deadline:         int64(ev.Deadline),
				Salt:             order.Salt,
				Epoch:            ev.Epoch,
			}
			return observedEvent{Kind: "lock", OrderID: ev.OrderID, Order: order, Lock: lock}, nil
		}, func(e observedEvent) { sv.solver.EnqueueOrder(e.Order); sv.validator.NotifyLock(e.OrderID) })
	if err != nil {
		slog.Warn("source observer", "error", err)
	}
}
