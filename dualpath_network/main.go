package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// DualPathNode is the merged dualpath node.
// It runs both engines in a single process with shared event indexing and database.
// Settlement proofs use gossip + threshold signatures — no HotStuff dependency.
type DualPathNode struct {
	cfg       DualPathNodeConfig
	store     *Store
	fromAddr  common.Address
	validatorSet map[string]uint64 // address → index

	// Shared chain clients
	sourceClient  *ethclient.Client
	targetClients map[uint64]*ethclient.Client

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
	flag.Parse()

	InitLogger(*logLevel)

	data, err := os.ReadFile(*configPath)
	if err != nil {
		slog.Error("read config", "path", *configPath, "error", err)
		os.Exit(1)
	}

	// Support multi-node single-process mode
	var multi struct{ Nodes []DualPathNodeConfig `json:"nodes"` }
	if err := json.Unmarshal(data, &multi); err == nil && len(multi.Nodes) > 0 {
		runMulti(multi.Nodes)
		return
	}

	var cfg DualPathNodeConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		slog.Error("parse config", "error", err)
		os.Exit(1)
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

	// Contract bindings (source chain)
	orderBook, err := NewOrderBook(cfg.Contracts.OrderBook, srcClient)
	if err != nil {
		return nil, fmt.Errorf("bind OrderBook: %w", err)
	}
	registry, err := NewSolverRegistry(cfg.Contracts.SolverRegistry, srcClient)
	if err != nil {
		return nil, fmt.Errorf("bind SolverRegistry: %w", err)
	}
	verifier, err := NewVerifier(cfg.Contracts.Verifier, srcClient)
	if err != nil {
		return nil, fmt.Errorf("bind Verifier: %w", err)
	}

	// Target chain clients + FillVault bindings
	targetClients := make(map[uint64]*ethclient.Client)
	fillVaults := make(map[uint64]*FillVaultContract)
	for _, tc := range cfg.TargetChains {
		client, err := ethclient.Dial(tc.RpcURL)
		if err != nil {
			return nil, fmt.Errorf("connect target chain %d (%s): %w", tc.ChainID, tc.RpcURL, err)
		}
		targetClients[tc.ChainID] = client

		fpAddr, ok := cfg.Contracts.FillVaults[tc.ChainID]
		if !ok {
			return nil, fmt.Errorf("no FillVault address for chain %d", tc.ChainID)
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
		cfg:           cfg,
		store:         store,
		fromAddr:      fromAddr,
		validatorSet:  validatorSet,
		sourceClient:  srcClient,
		targetClients: targetClients,
		ctx:           ctx,
		cancel:        cancel,
	}

	// Create solver engine
	sv.solver = NewSolverEngine(
		cfg, store, srcClient, targetClients,
		orderBook, fillVaults, registry, verifier,
		pk, fromAddr, ctx,
	)

	// Create validator engine
	sv.validator, err = NewValidatorEngine(
		cfg, store, srcClient, targetClients,
		orderBook, registry, fillVaults,
		pk, fromAddr, ctx,
	)
	if err != nil {
		return nil, fmt.Errorf("create validator engine: %w", err)
	}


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
	sv.wg.Wait()
	sv.sourceClient.Close()
	for _, c := range sv.targetClients {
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
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sv.ctx.Done():
			return
		case <-ticker.C:
			sv.pollSourceOrderLocked()
		}
	}
}

func (sv *DualPathNode) pollSourceOrderLocked() {
	lastBlock := sv.store.GetLastBlock(sv.cfg.SourceChain.ChainID)
	header, err := sv.sourceClient.HeaderByNumber(sv.ctx, nil)
	if err != nil {
		slog.Warn("indexer: get source header", "error", err)
		return
	}
	currentBlock := header.Number.Uint64()
	if lastBlock == 0 && currentBlock > 50 {
		lastBlock = currentBlock - 50
	}
	if currentBlock <= lastBlock {
		return
	}

	eventSig := sv.solver.orderBook.ABI().Events["OrderLocked"].ID
	query := ethereum.FilterQuery{
		FromBlock: new(big.Int).SetUint64(lastBlock + 1),
		ToBlock:   new(big.Int).SetUint64(currentBlock),
		Addresses: []common.Address{sv.solver.orderBook.Address()},
		Topics:    [][]common.Hash{{eventSig}},
	}

	logs, err := sv.sourceClient.FilterLogs(sv.ctx, query)
	if err != nil {
		slog.Warn("indexer: filter source logs", "error", err)
		return
	}

	for _, log := range logs {
		eventKey := fmt.Sprintf("src:%d:%s:%d", sv.cfg.SourceChain.ChainID, log.TxHash.Hex(), log.Index)
		if sv.store.IsEventProcessed(eventKey) {
			continue
		}

		ev, err := ParseOrderLocked(sv.solver.orderBook.ABI(), log)
		if err != nil {
			continue
		}

		// Build order from on-chain data
		orderID := common.HexToHash(ev.OrderID)
		onChain, err := sv.solver.orderBook.GetOrder(orderID)
		if err != nil {
			continue
		}

		recipient := "0x" + hex.EncodeToString(onChain.Recipient[:])
		token := onChain.Token.Hex()

		order := &StoredOrder{
			OrderID:      ev.OrderID,
			User:         onChain.User.Hex(),
			Token:        token,
			Amount:       onChain.Amount.String(),
			Fee:          onChain.Fee.String(),
			TargetChain:  onChain.TargetChain.Uint64(),
			Recipient:    recipient,
			Solver:       onChain.Solver.Hex(),
			Status:       StatusPending,
			SourceTxHash: ev.TxHash,
			SourceBlock:  ev.BlockNum,
			CreatedAt:    time.Now().Unix(),
			Timeout:      onChain.Timeout.Int64(),
		}

		sv.store.UpsertOrder(order)
		sv.store.MarkEventProcessed(eventKey, ev.OrderID)

		// Feed to solver engine
		sv.solver.EnqueueOrder(order)

		// Also create StoredLock for validator engine matching
		// (shared indexer — events read once, fed to both engines)
		lock := &StoredLock{
			OrderID:      ev.OrderID,
			User:         onChain.User.Hex(),
			Amount:       onChain.Amount.String(),
			TargetChain:  onChain.TargetChain.Uint64(),
			Recipient:    recipient,
			SourceTxHash: ev.TxHash,
			SourceBlock:  ev.BlockNum,
			CreatedAt:    time.Now().Unix(),
		}
		sv.store.UpsertLock(lock)
		sv.validator.NotifyLock(ev.OrderID)

		slog.Info("[OVERHEAD] lock_detected", "orderId", shortID(ev.OrderID), "ts", time.Now().UnixMicro())
					slog.Info("indexer: new order locked",
			"orderId", shortID(ev.OrderID),
			"amount", onChain.Amount.String(),
		)
	}

	if currentBlock > lastBlock {
		sv.store.SetLastBlock(sv.cfg.SourceChain.ChainID, currentBlock)
	}
}
