package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/big"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
)

const maxRetries = 5
const retryBaseDelay = 2 * time.Second
const maxAssignmentRetries = 10        // max times solver waits for validator assignment
const assignmentRetryBase = 2 * time.Second

// SolverEngine manages the order lifecycle from the solver's perspective.
type SolverEngine struct {
	cfg    DualPathNodeConfig
	store  *Store

	// Chain clients (shared with ValidatorEngine)
	sourceClient  *ethclient.Client
	targetClients map[uint64]*ethclient.Client

	// Contract bindings
	orderBook      *OrderBookContract
	fillVaults      map[uint64]*FillVaultContract
	solverRegistry *SolverRegistryContract
	verifier       *VerifierContract

	// Signing
	privateKey *ecdsa.PrivateKey
	fromAddr   common.Address

	// Solver parameters
	discountBps int64

	// Order queue (fed by shared event indexer)
	orderQueue chan string

	// Cached endpoint for fast lookup before on-chain registration confirms (~12s delay).
	cachedEndpoint string
	endpointMu     sync.Mutex

	// Outbound claim gossip: called after risk assessment passes to broadcast
	// an OrderClaim to all peers. Wired by DualPathNode.
	broadcastClaimFn func(orderID, solver, sigHex string)

	ctx    context.Context
}

func NewSolverEngine(
	cfg DualPathNodeConfig,
	store *Store,
	sourceClient *ethclient.Client,
	targetClients map[uint64]*ethclient.Client,
	orderBook *OrderBookContract,
	fillVaults map[uint64]*FillVaultContract,
	solverRegistry *SolverRegistryContract,
	verifier *VerifierContract,
	privateKey *ecdsa.PrivateKey,
	fromAddr common.Address,
	ctx context.Context,
) *SolverEngine {
	discount := cfg.DiscountBps
	if discount == 0 {
		discount = 500 // 默认 5%
	}

	return &SolverEngine{
		cfg:            cfg,
		store:          store,
		sourceClient:   sourceClient,
		targetClients:  targetClients,
		orderBook:      orderBook,
		fillVaults:      fillVaults,
		solverRegistry: solverRegistry,
		verifier:       verifier,
		privateKey:     privateKey,
		fromAddr:       fromAddr,
		discountBps:    discount,
		orderQueue:     make(chan string, 1000),
		ctx:            ctx,
	}
}

// SetBroadcastClaimFn registers the outbound claim gossip callback.
func (se *SolverEngine) SetBroadcastClaimFn(fn func(orderID, solver, sigHex string)) {
	se.broadcastClaimFn = fn
}

// RecoverAndStart recovers stuck orders from the database, syncs on-chain capacity, and starts the worker.
func (se *SolverEngine) RecoverAndStart() {
	stuck, err := se.store.FindOrdersByStatus([]string{
		StatusClaimed, StatusAssigned, StatusFilling, StatusFilled, StatusAwaitingSig, StatusSettling,
	})
	if err != nil {
		slog.Warn("find stuck orders", "error", err)
	}
	for _, o := range stuck {
		se.orderQueue <- o.OrderID
	}
	slog.Info("solver engine: recovered stuck orders", "count", len(stuck))

	// Verify on-chain registration matches local config (蓝图: "solver交易域还要再明确一点")
	se.VerifyOnChainRegistration()

	// Sync on-chain capacity with actual wallet/FillVault balances
	se.SyncCapacity()

	// Register solver endpoint on-chain for proof delivery
	se.RegisterEndpoint()

	go se.worker()
}

// VerifyOnChainRegistration checks that the local config's target chains match
// what's registered on-chain in SolverRegistry. Mismatches are logged as warnings
// because the solver can still operate — but the on-chain state is authoritative.
func (se *SolverEngine) VerifyOnChainRegistration() {
	active, err := se.solverRegistry.IsActiveSolver(se.fromAddr)
	if err != nil {
		slog.Error("solver: cannot check on-chain registration", "error", err)
		return
	}
	if !active {
		slog.Warn("solver: NOT registered as active solver on-chain — will not be able to claim orders")
		return
	}

	slog.Info("solver: on-chain registration verified", "address", se.fromAddr.Hex())

	// Check each configured target chain
	onChainChains := make(map[uint64]bool)
	missingOnChain := make([]uint64, 0)

	for _, tc := range se.cfg.TargetChains {
		supported, err := se.solverRegistry.IsChainSupported(se.fromAddr, tc.ChainID)
		if err != nil {
			slog.Warn("solver: cannot check chain support", "chainId", tc.ChainID, "error", err)
			continue
		}
		if supported {
			onChainChains[tc.ChainID] = true
		} else {
			missingOnChain = append(missingOnChain, tc.ChainID)
		}
	}

	if len(missingOnChain) > 0 {
		slog.Warn("solver: configured target chains NOT registered on-chain — orders for these chains will be rejected",
			"missingChainIds", missingOnChain)
	}

	// Check if there are on-chain registrations for chains NOT in local config
	for _, tc := range se.cfg.TargetChains {
		if onChainChains[tc.ChainID] {
			slog.Info("solver: chain support confirmed",
				"chainId", tc.ChainID,
				"name", tc.Name,
			)
		}
	}
}

// SyncCapacity updates the solver's on-chain service capacity (SolverRegistry.capacity)
// to match its actual available liquidity on each target chain.
// This implements the blueprint's "solver预先在交易合约登记可服务额度" as an active,
// self-managed declaration rather than a fire-and-forget registration value.
func (se *SolverEngine) SyncCapacity() {
	srcChainID := new(big.Int).SetUint64(se.cfg.SourceChain.ChainID)

	for _, tc := range se.cfg.TargetChains {
		chainID := tc.ChainID

		// Read current on-chain capacity
		onChainCap, err := se.solverRegistry.GetSolverCapacity(se.fromAddr, chainID)
		if err != nil {
			slog.Warn("solver: get on-chain capacity", "chainId", chainID, "error", err)
			continue
		}

		// Determine actual available liquidity
		// For native token: check EOA balance on target chain
		// For ERC20: check FillVault balance (in a real multi-token setup, sum all tokens)
		targetClient, ok := se.targetClients[chainID]
		if !ok {
			continue
		}
		actualBalance, err := targetClient.BalanceAt(se.ctx, se.fromAddr, nil)
		if err != nil {
			slog.Warn("solver: get target chain balance", "chainId", chainID, "error", err)
			continue
		}

		// Only update if significantly different (>10% change or >0.01 ETH diff)
		diff := new(big.Int).Sub(actualBalance, onChainCap)
		diffAbs := new(big.Int).Abs(diff)
		threshold := new(big.Int).Div(onChainCap, big.NewInt(10)) // 10% threshold
		minDiff := new(big.Int).Mul(big.NewInt(10), big.NewInt(1e15)) // 0.01 ETH
		if threshold.Cmp(minDiff) < 0 {
			threshold = minDiff
		}

		if diffAbs.Cmp(threshold) <= 0 {
			slog.Debug("solver: capacity in sync",
				"chainId", chainID,
				"onChain", onChainCap.String(),
				"actual", actualBalance.String(),
			)
			continue
		}

		// Update on-chain capacity
		slog.Info("solver: updating on-chain capacity",
			"chainId", chainID,
			"oldCapacity", onChainCap.String(),
			"newCapacity", actualBalance.String(),
		)

		err = Retry(maxRetries, retryBaseDelay, func() error {
			opts, err := bind.NewKeyedTransactorWithChainID(se.privateKey, srcChainID)
			if err != nil {
				return err
			}
			opts.Context = se.ctx

			tx, err := se.solverRegistry.SetCapacity(opts, chainID, actualBalance)
			if err != nil {
				if IsRetryable(err) {
					return err
				}
				return fmt.Errorf("non-retryable: %w", err)
			}
			slog.Info("solver: setCapacity tx sent",
				"chainId", chainID,
				"capacity", actualBalance.String(),
				"tx", tx.Hash().Hex(),
			)
			return nil
		})
		if err != nil {
			slog.Error("solver: setCapacity failed", "chainId", chainID, "error", err)
		}
	}
}


// RegisterEndpoint sets this solver endpoint on-chain for proof delivery.
// The on-chain transaction takes ~12s to confirm, so we cache the endpoint locally
// for immediate availability — the ValidatorEngine uses this cache as a fallback
// when GetSolverEndpoint returns empty during the registration window.
func (se *SolverEngine) RegisterEndpoint() {
	endpoint := fmt.Sprintf("http://127.0.0.1:%d", se.cfg.APIPort)

	// Cache immediately — available before the on-chain TX confirms.
	se.endpointMu.Lock()
	se.cachedEndpoint = endpoint
	se.endpointMu.Unlock()
	slog.Info("solver: endpoint cached locally", "endpoint", endpoint)

	chainID := big.NewInt(int64(se.cfg.SourceChain.ChainID))
	opts, err := bind.NewKeyedTransactorWithChainID(se.privateKey, chainID)
	if err != nil {
		slog.Warn("solver: cannot create transactor for endpoint registration", "error", err)
		return
	}
	opts.Context = se.ctx
	tx, err := se.solverRegistry.SetEndpoint(opts, endpoint)
	if err != nil {
		slog.Warn("solver: setEndpoint failed", "endpoint", endpoint, "error", err)
		return
	}
	slog.Info("solver: endpoint registered on-chain", "endpoint", endpoint, "tx", tx.Hash().Hex()[:20]+"...")
}

// GetEndpoint returns the locally cached solver endpoint.
// Used by ValidatorEngine as a fallback when the on-chain registration hasn't confirmed yet.
func (se *SolverEngine) GetEndpoint() string {
	se.endpointMu.Lock()
	defer se.endpointMu.Unlock()
	return se.cachedEndpoint
}

// EnqueueOrder feeds an order into the solver worker from the shared event indexer.
func (se *SolverEngine) EnqueueOrder(order *StoredOrder) {
	// Only accept orders assigned to us or with no solver specified
	if order.Solver == "0x0000000000000000000000000000000000000000" ||
		strings.EqualFold(order.Solver, se.fromAddr.Hex()) {
		select {
		case se.orderQueue <- order.OrderID:
		default:
			slog.Warn("order queue full, dropping", "orderId", shortID(order.OrderID))
		}
	}
}

// ========== Worker ==========

func (se *SolverEngine) worker() {
	for orderID := range se.orderQueue {
		se.processOrder(orderID)
	}
}

func (se *SolverEngine) processOrder(orderID string) {
	order, err := se.store.GetOrder(orderID)
	if err != nil || order == nil {
		slog.Error("order not found", "orderId", orderID)
		return
	}

	slog.Info("solver: processing order", "orderId", shortID(orderID), "status", order.Status)

	switch order.Status {
	case StatusPending:
		// Wait for confirmations before risk assessment.
		currentBlock, err := se.sourceClient.BlockNumber(se.ctx)
		if err != nil {
			slog.Warn("solver: cannot get current block, retrying", "orderId", shortID(order.OrderID))
			se.retryPending(order)
			return
		}
		confirmations := currentBlock - order.SourceBlock
		minConfirmations := se.cfg.SourceChain.HighRiskConf
		if confirmations < minConfirmations {
			slog.Info("solver: waiting for confirmations",
				"orderId", shortID(order.OrderID),
				"have", confirmations, "need", minConfirmations)
			se.retryPending(order)
			return
		}

		approved, reason := se.assessRisk(order)
		if !approved {
			se.store.UpdateStatus(order.OrderID, StatusRejected, map[string]interface{}{"error": reason})
			slog.Warn("solver: order rejected", "orderId", shortID(order.OrderID), "reason", reason)
			return
		}

		// Risk assessment passed — actively submit a claim to the network.
		// Risk-averse solvers (high confirmation requirements) naturally claim
		// later, giving risk-tolerant solvers a selection advantage.
		se.store.UpdateStatus(order.OrderID, StatusClaimed, nil)
		order.Status = StatusClaimed

		sigHex, err := SignSettlementMessageHex(se.privateKey,
			order.OrderID, se.fromAddr.Hex(),
			fmt.Sprintf("0x%016x", se.discountBps))
		if err != nil {
			slog.Error("solver: sign claim", "orderId", shortID(order.OrderID), "error", err)
			se.retryPending(order)
			return
		}

		// Gossip claim to peers via ValidatorEngine P2P network
		if se.broadcastClaimFn != nil {
			se.broadcastClaimFn(order.OrderID, se.fromAddr.Hex(), sigHex)
		}

		slog.Info("solver: claim submitted, awaiting winner selection",
			"orderId", shortID(order.OrderID), "discountBps", se.discountBps)

		// Re-enqueue to check selection result after a delay
		delay := 2 * time.Second
		time.AfterFunc(delay, func() {
			select {
			case se.orderQueue <- order.OrderID:
			default:
			}
		})
		return
	case StatusClaimed:
		// Check if we have been selected as the winner by validator network
		orderIDHash := common.HexToHash(order.OrderID)
		oi, err := se.orderBook.GetOrder(orderIDHash)
		if err == nil && oi.Solver == se.fromAddr {
			slog.Info("solver: selected as winner", "orderId", shortID(order.OrderID))
			se.store.UpdateStatus(order.OrderID, StatusAssigned, nil)
			order.Status = StatusAssigned
			se.doFill(order, true)
			return
		}
		// Another solver selected — we serve as validator for this order
		if err == nil && oi.Solver != (common.Address{}) && oi.Solver != se.fromAddr {
			slog.Info("solver: not selected, acting as validator",
				"orderId", shortID(order.OrderID),
				"selected", oi.Solver.Hex()[:10]+"...")
			return
		}
		// Still waiting — retry
		retries := order.RetryCount
		if retries >= maxAssignmentRetries {
			se.store.UpdateStatus(order.OrderID, StatusFailed,
				map[string]interface{}{"error": "selection timeout"})
			return
		}
		delay := assignmentRetryBase * (1 << retries)
		maxDelay := 60 * time.Second
		if delay > maxDelay {
			delay = maxDelay
		}
		se.store.UpdateStatus(order.OrderID, StatusClaimed, map[string]interface{}{
			"retryCount": retries + 1,
		})
		time.AfterFunc(delay, func() {
			select {
			case se.orderQueue <- order.OrderID:
			default:
			}
		})
		return
	case StatusAssigned:
		// Selected by validator network — fill directly, no jitter
		slog.Info("solver: selected, filling directly",
			"orderId", shortID(order.OrderID))
		se.doFill(order, true)
		// Fast assignment by validator network — fill directly, no jitter
		slog.Info("solver: fast assign path, filling directly",
			"orderId", shortID(order.OrderID))
		se.doFill(order, true)
	case StatusFilling:
		se.doFill(order)
	case StatusFilled:
		if order.Signature != "" {
			slog.Info("solver: found stored signature, retrying settlement",
				"orderId", shortID(orderID))
			se.doSettleWithProof(order, order.Signature)
		} else {
			slog.Info("solver: awaiting local proof extraction",
				"orderId", shortID(orderID))
		}
	case StatusAwaitingSig:
		if order.Signature != "" {
			slog.Info("solver: recovering settlement with stored signature",
				"orderId", shortID(orderID))
			se.doSettleWithProof(order, order.Signature)
		}
	case StatusSettling:
		if order.Signature != "" {
			se.doSettleWithProof(order, order.Signature)
		}
	default:
		slog.Debug("solver: order in terminal state", "orderId", shortID(orderID), "status", order.Status)
	}
}

// ========== Proof Extraction (called from ValidatorEngine's HotStuff callback) ==========

// OnSettlementProofReady is called by ValidatorEngine when HotStuff decides a block
// containing a settlement cert that belongs to this solver.
//
// IMPORTANT: In a 5-node network, 4 peer validators will all HTTP-push the same proof
// to this solver's endpoint (in addition to the local callback on the solver's own node).
// This method MUST be idempotent — only the first arrival processes the proof; subsequent
// calls see the order already in AWAITING_SIG/SETTLING/SETTLED and skip.
func (se *SolverEngine) OnSettlementProofReady(orderID, proofHex string) {
	order, err := se.store.GetOrder(orderID)
	if err != nil || order == nil {
		slog.Error("solver: settlement proof for unknown order", "orderId", shortID(orderID))
		return
	}

	// Deduplication guard: if order already has a proof or is past settlement,
	// this is a duplicate delivery (dual-path: local callback + HTTP pushes from peers).
	// Skip to avoid concurrent doSettleWithProof calls.
	switch order.Status {
	case StatusPending, StatusAssessing, StatusAssigned, StatusRejected, StatusFilling:
		// These states should not receive proofs, but accept them anyway.
	case StatusFilled:
		// Normal path: order is filled, proof just arrived. Process it.
	case StatusAwaitingSig, StatusSettling:
		// Proof already received and being processed (or about to be).
		// This is a duplicate — skip.
		slog.Info("solver: proof already received, skipping duplicate",
			"orderId", shortID(orderID), "status", order.Status)
		return
	case StatusSettled, StatusFailed:
		// Terminal state — skip.
		slog.Debug("solver: order in terminal state, skipping proof",
			"orderId", shortID(orderID), "status", order.Status)
		return
	}

	slog.Info("[OVERHEAD] proof_delivered", "orderId", shortID(orderID), "ts", time.Now().UnixMicro())
		slog.Info("solver: settlement proof received, persisting and starting settlement",
		"orderId", shortID(orderID),
		"status", order.Status,
	)

	// Persist the signature BEFORE settlement so crash recovery can resume.
	se.store.UpdateStatus(order.OrderID, StatusAwaitingSig, map[string]interface{}{
		"signature": proofHex,
	})
	order.Signature = proofHex
	order.Status = StatusAwaitingSig

	se.doSettleWithProof(order, proofHex)
}

// OnSolverAssigned is called by ValidatorEngine when this node is deterministically
// selected as the solver. The order is enqueued directly to fill (skipping claim).
func (se *SolverEngine) OnSolverAssigned(orderID string) {
	slog.Info("solver: locally assigned by validator network",
		"orderId", shortID(orderID))

	order, err := se.store.GetOrder(orderID)
	if err != nil || order == nil {
		slog.Warn("solver: assigned order not found", "orderId", shortID(orderID))
		return
	}

	if order.Status != StatusPending {
		slog.Debug("solver: assigned order not pending",
			"orderId", shortID(orderID), "status", order.Status)
		return
	}

	se.store.UpdateStatus(order.OrderID, StatusAssigned, nil)
	order.Status = StatusAssigned

	// Enqueue for immediate processing
	select {
	case se.orderQueue <- order.OrderID:
	default:
		slog.Warn("solver: order queue full for assigned order",
			"orderId", shortID(orderID))
	}
}

// ========== Helpers ==========

// retryPending schedules a delayed re-processing of a PENDING order.
// Used when the order is not yet ready (insufficient confirmations, chain error, etc.).
func (se *SolverEngine) retryPending(order *StoredOrder) {
	retries := order.RetryCount
	if retries >= maxAssignmentRetries {
		se.store.UpdateStatus(order.OrderID, StatusFailed,
			map[string]interface{}{"error": "max retries exceeded for pending order"})
		slog.Error("solver: pending retries exhausted",
			"orderId", shortID(order.OrderID), "retries", retries)
		return
	}
	delay := assignmentRetryBase * (1 << retries)
	maxDelay := 60 * time.Second
	if delay > maxDelay {
		delay = maxDelay
	}
	se.store.UpdateStatus(order.OrderID, StatusPending, map[string]interface{}{
		"retryCount": retries + 1,
	})
	time.AfterFunc(delay, func() {
		select {
		case se.orderQueue <- order.OrderID:
		default:
		}
	})
}

// ========== Risk Assessment ==========

func (se *SolverEngine) assessRisk(order *StoredOrder) (bool, string) {
	src := se.cfg.SourceChain

	// 1. Confirmation count
	currentBlock, err := se.sourceClient.BlockNumber(se.ctx)
	if err != nil {
		return false, "cannot get current block"
	}
	confirmations := currentBlock - order.SourceBlock
	minConf := src.HighRiskConf
	if confirmations < minConf {
		return false, fmt.Sprintf("confirmations too low: %d < %d", confirmations, minConf)
	}

	// 2. Risk classification
	riskLevelName, profitMult := se.classifyRisk(confirmations)

	// 3. Query on-chain chain risk params
	chainRiskLevel, _, err := se.orderBook.GetChainRiskParams(order.TargetChain)
	if err != nil {
		slog.Warn("cannot query chain risk params, using defaults",
			"chainId", order.TargetChain, "error", err)
		chainRiskLevel = 2
	}
	onChainRiskNames := map[uint8]string{1: "极低风险", 2: "低风险", 3: "中风险", 4: "高风险"}

	// 4. Solver active check
	active, err := se.solverRegistry.IsActiveSolver(se.fromAddr)
	if err != nil || !active {
		return false, "solver not active"
	}

	// 5. Chain support
	supported, err := se.solverRegistry.IsChainSupported(se.fromAddr, order.TargetChain)
	if err != nil || !supported {
		return false, fmt.Sprintf("chain %d not supported", order.TargetChain)
	}

	// 6. Liquidity check
	amount := WeiToBig(order.Amount)
	isNative := order.Token == "0x0000000000000000000000000000000000000000"
	if targetClient, ok := se.targetClients[order.TargetChain]; ok {
		if isNative {
			balance, err := targetClient.BalanceAt(se.ctx, se.fromAddr, nil)
			if err != nil {
				return false, fmt.Sprintf("cannot check EOA balance: %v", err)
			}
			if balance.Cmp(amount) < 0 {
				return false, fmt.Sprintf("insufficient EOA balance: have %s, need %s", balance.String(), amount.String())
			}
		} else {
			tokenAddr := common.HexToAddress(order.Token)
			if fp, ok := se.fillVaults[order.TargetChain]; ok {
				balance, err := fp.GetBalance(se.fromAddr, tokenAddr)
				if err != nil {
					return false, fmt.Sprintf("cannot check FillVault balance: %v", err)
				}
				if balance.Cmp(amount) < 0 {
					return false, fmt.Sprintf("insufficient FillVault balance: have %s, need %s", balance.String(), amount.String())
				}
			} else {
				return false, fmt.Sprintf("no FillVault for chain %d", order.TargetChain)
			}
		}
	} else {
		return false, fmt.Sprintf("no target client for chain %d", order.TargetChain)
	}

	// 7. Profitability
	effectiveMult := profitMult
	if float64(chainRiskLevel) > effectiveMult {
		effectiveMult = float64(chainRiskLevel)
	}

	fee := WeiToBig(order.Fee)
	gasCost := se.estimateGasCost(order.TargetChain)
	netProfit := new(big.Int).Sub(fee, gasCost)

	baseMinProfit := WeiToBig(se.cfg.MinProfitWei)
	adjMinProfit := float64(baseMinProfit.Int64()) * effectiveMult
	minProfit := new(big.Int).SetInt64(int64(adjMinProfit))

	if netProfit.Cmp(minProfit) < 0 {
		return false, fmt.Sprintf("net profit too low (risk=%s onchain=%s x%.1f): fee %s - gas %s = %s < min %s",
			riskLevelName, onChainRiskNames[chainRiskLevel], effectiveMult,
			fee.String(), gasCost.String(), netProfit.String(), minProfit.String())
	}

	// 8. Gas price
	gasPrice, _ := se.sourceClient.SuggestGasPrice(se.ctx)
	if gasPrice != nil && gasPrice.Cmp(new(big.Int).SetInt64(src.MaxGasGwei*1e9)) > 0 {
		return false, fmt.Sprintf("gas price too high: %d gwei > %d gwei", gasPrice.Int64()/1e9, src.MaxGasGwei)
	}

	// 9. Amount limit
	maxAmount := WeiToBig(se.cfg.MaxAmountWei)
	if amount.Cmp(maxAmount) > 0 {
		return false, fmt.Sprintf("amount exceeds max: %s > %s", amount.String(), maxAmount.String())
	}

	// 10. Timeout
	if order.Timeout > 0 && time.Now().Unix() > order.Timeout {
		return false, "order expired"
	}

	slog.Info("solver: risk assessment passed",
		"orderId", shortID(order.OrderID),
		"confirmRiskLevel", riskLevelName,
		"onChainRiskLevel", fmt.Sprintf("%d (%s)", chainRiskLevel, onChainRiskNames[chainRiskLevel]),
		"confirmations", confirmations,
		"fee", fee.String(),
		"netProfit", netProfit.String(),
	)
	return true, ""
}

func (se *SolverEngine) classifyRisk(confirmations uint64) (string, float64) {
	src := se.cfg.SourceChain

	if src.Confirmations > 0 && confirmations >= src.Confirmations {
		return "极低风险", 1.0
	}
	if src.LowRiskConf > 0 && confirmations >= src.LowRiskConf {
		m := src.LowRiskMultiplier
		if m == 0 {
			m = 1.5
		}
		return "低风险", m
	}
	if src.MediumRiskConf > 0 && confirmations >= src.MediumRiskConf {
		m := src.MediumRiskMultiplier
		if m == 0 {
			m = 2.0
		}
		return "中风险", m
	}
	m := src.HighRiskMultiplier
	if m == 0 {
		m = 3.0
	}
	return "高风险", m
}

func (se *SolverEngine) estimateGasCost(targetChainID uint64) *big.Int {
	const fillGas = 120_000
	const settleGas = 180_000
	const totalGas = fillGas + settleGas

	gasPrice, err := se.sourceClient.SuggestGasPrice(se.ctx)
	if err != nil {
		gasPrice = big.NewInt(20_000_000_000)
	}
	gasPriceWithMargin := new(big.Int).Mul(gasPrice, big.NewInt(120))
	gasPriceWithMargin = gasPriceWithMargin.Div(gasPriceWithMargin, big.NewInt(100))

	return new(big.Int).Mul(big.NewInt(totalGas), gasPriceWithMargin)
}

// ========== Claim ==========

// ========== Fill ==========

func (se *SolverEngine) doFill(order *StoredOrder, skipJitter ...bool) {
	orderID := common.HexToHash(order.OrderID)
	sourceTxHash := common.HexToHash(order.SourceTxHash)
	isNative := order.Token == "0x0000000000000000000000000000000000000000"
	amount := WeiToBig(order.Amount)
	recipient := Bytes32ToAddress(order.Recipient)
	chainID := new(big.Int).SetUint64(order.TargetChain)

	fp, ok := se.fillVaults[order.TargetChain]
	if !ok {
		se.store.UpdateStatus(order.OrderID, StatusFailed,
			map[string]interface{}{"error": fmt.Sprintf("no FillVault for chain %d", order.TargetChain)})
		return
	}

	// Dedup check
	filled, err := fp.FilledOrders(orderID)
	if err == nil && filled {
		se.store.UpdateStatus(order.OrderID, StatusRejected,
			map[string]interface{}{"error": "order already filled on FillVault"})
		slog.Warn("solver: order already filled, skipping", "orderId", shortID(order.OrderID))
		return
	}

	se.store.UpdateStatus(order.OrderID, StatusFilling, nil)

	// Random jitter to reduce fill collisions — skip if assigned by validator network
	shouldSkipJitter := len(skipJitter) > 0 && skipJitter[0]
	if !shouldSkipJitter {
		jitter := time.Duration(rand.Intn(3000)) * time.Millisecond
		slog.Debug("solver: fill jitter", "orderId", shortID(order.OrderID), "delay", jitter)
		select {
		case <-se.ctx.Done():
			return
		case <-time.After(jitter):
		}
	}

	// Re-check
	filled, err = fp.FilledOrders(orderID)
	if err == nil && filled {
		se.store.UpdateStatus(order.OrderID, StatusRejected,
			map[string]interface{}{"error": "beaten by another solver"})
		slog.Info("solver: beaten by another solver", "orderId", shortID(order.OrderID))
		return
	}

	// Send fill tx
	var txHash common.Hash
	err = Retry(maxRetries, retryBaseDelay, func() error {
		opts, err := bind.NewKeyedTransactorWithChainID(se.privateKey, chainID)
		if err != nil {
			return err
		}
		opts.Context = se.ctx

		var tx *types.Transaction
		if isNative {
			opts.Value = amount
			tx, err = fp.FillOrderETH(opts, orderID, recipient, se.cfg.SourceChain.ChainID, sourceTxHash)
		} else {
			tokenAddr := common.HexToAddress(order.Token)
			tx, err = fp.FillOrderERC20(opts, orderID, tokenAddr, amount, recipient, se.cfg.SourceChain.ChainID, sourceTxHash)
		}
		if err != nil {
			if IsRetryable(err) {
				return err
			}
			return fmt.Errorf("non-retryable: %w", err)
		}
		txHash = tx.Hash()
		slog.Info("solver: fill tx sent", "orderId", shortID(order.OrderID), "tx", txHash.Hex())
		return nil
	})

	if err != nil {
		se.store.UpdateStatus(order.OrderID, StatusFailed,
			map[string]interface{}{"error": err.Error()})
		slog.Error("solver: fill failed", "orderId", shortID(order.OrderID), "error", err)
		return
	}

	receipt, err := fp.WaitForReceipt(se.ctx, txHash)
	if err != nil {
		se.store.UpdateStatus(order.OrderID, StatusFailed,
			map[string]interface{}{"error": fmt.Sprintf("wait receipt: %v", err)})
		return
	}
	if receipt.Status != types.ReceiptStatusSuccessful {
		filledNow, _ := fp.FilledOrders(orderID)
		if filledNow {
			se.store.UpdateStatus(order.OrderID, StatusRejected,
				map[string]interface{}{"error": "beaten by another solver"})
		} else {
			se.store.UpdateStatus(order.OrderID, StatusFailed,
				map[string]interface{}{"error": "fill tx reverted"})
		}
		return
	}

	// Extract fillTxHash from receipt
	fillTxHash, err := ParseFillTxHash(fp.ABI(), fp.address, receipt, orderID)
	if err != nil {
		slog.Warn("solver: parse fillTxHash from receipt", "orderId", shortID(order.OrderID), "error", err)
		fillTxHash = orderID // fallback
	}

	se.store.UpdateStatus(order.OrderID, StatusFilled, map[string]interface{}{
		"fillTxHash": common.Hash(fillTxHash).Hex(),
		"filledAt":   time.Now().Unix(),
	})
	slog.Info("solver: order filled", "orderId", shortID(order.OrderID))
}

// ========== Settlement (self-service proof) ==========

// doSettleWithProof settles an order using a locally-extracted proof from HotStuff.
// This replaces the old flow where proof was received via HTTP POST from validators.
func (se *SolverEngine) doSettleWithProof(order *StoredOrder, proofHex string) {
	se.store.UpdateStatus(order.OrderID, StatusSettling, map[string]interface{}{"signature": proofHex})

	sigBytes, err := hex.DecodeString(strings.TrimPrefix(proofHex, "0x"))
	if err != nil {
		slog.Error("solver: decode signature", "orderId", shortID(order.OrderID), "error", err)
		return
	}

	orderID := common.HexToHash(order.OrderID)
	fillTxHash := common.HexToHash(order.FillTxHash)
	srcChainID := new(big.Int).SetUint64(se.cfg.SourceChain.ChainID)

	// Local signature verification
	valid, err := se.verifier.Verify(orderID, se.fromAddr, fillTxHash, sigBytes)
	if err != nil || !valid {
		slog.Error("solver: signature verification failed", "orderId", shortID(order.OrderID), "error", err)
		return
	}

	// Step 1: verifyOrder on-chain (Filled → Verified)
	onChainOrder, err := se.orderBook.GetOrder(orderID)
	alreadyVerified := false
	if err == nil && onChainOrder.Status == 1 {
		alreadyVerified = true
		slog.Info("solver: order already Verified on-chain, skipping verifyOrder",
			"orderId", shortID(order.OrderID))
	}

	var verifyTxHash common.Hash
	if !alreadyVerified {
		err = Retry(maxRetries, retryBaseDelay, func() error {
			opts, err := bind.NewKeyedTransactorWithChainID(se.privateKey, srcChainID)
			if err != nil {
				return err
			}
			opts.Context = se.ctx

			tx, err := se.orderBook.VerifyOrder(opts, orderID, se.fromAddr, fillTxHash, sigBytes)
			if err != nil {
				if IsRetryable(err) {
					return err
				}
				return fmt.Errorf("non-retryable: %w", err)
			}
			verifyTxHash = tx.Hash()
			slog.Info("solver: verifyOrder tx sent", "orderId", shortID(order.OrderID), "tx", verifyTxHash.Hex())
			return nil
		})
		if err != nil {
			se.store.UpdateStatus(order.OrderID, StatusFailed,
				map[string]interface{}{"error": fmt.Sprintf("verifyOrder: %v", err)})
			slog.Error("solver: verifyOrder failed", "orderId", shortID(order.OrderID), "error", err)
			return
		}

		receipt, err := se.orderBook.WaitForReceipt(se.ctx, verifyTxHash)
		if err != nil || receipt.Status != types.ReceiptStatusSuccessful {
			se.store.UpdateStatus(order.OrderID, StatusFailed,
				map[string]interface{}{"error": "verifyOrder tx reverted"})
			return
		}
		slog.Info("solver: order verified on-chain", "orderId", shortID(order.OrderID))
	}

	// Step 2: settleAndWithdraw (Verified → Settled)
	var settleTxHash common.Hash
	err = Retry(maxRetries, retryBaseDelay, func() error {
		opts, err := bind.NewKeyedTransactorWithChainID(se.privateKey, srcChainID)
		if err != nil {
			return err
		}
		opts.Context = se.ctx

		tx, err := se.orderBook.SettleAndWithdraw(opts, orderID)
		if err != nil {
			if IsRetryable(err) {
				return err
			}
			return fmt.Errorf("non-retryable: %w", err)
		}
		settleTxHash = tx.Hash()
		slog.Info("solver: settle tx sent", "orderId", shortID(order.OrderID), "tx", settleTxHash.Hex())
		return nil
	})
	if err != nil {
		se.store.UpdateStatus(order.OrderID, StatusFailed,
			map[string]interface{}{"error": fmt.Sprintf("settle: %v", err)})
		slog.Error("solver: settle failed", "orderId", shortID(order.OrderID), "error", err)
		return
	}

	receipt, err := se.orderBook.WaitForReceipt(se.ctx, settleTxHash)
	if err != nil || receipt.Status != types.ReceiptStatusSuccessful {
		se.store.UpdateStatus(order.OrderID, StatusFailed,
			map[string]interface{}{"error": "settle tx reverted"})
		slog.Error("solver: settle reverted", "orderId", shortID(order.OrderID), "tx", settleTxHash.Hex())
		return
	}

	se.store.UpdateStatus(order.OrderID, StatusSettled, map[string]interface{}{
		"verifyTxHash": verifyTxHash.Hex(),
		"settleTxHash": settleTxHash.Hex(),
		"settledAt":    time.Now().Unix(),
	})
	slog.Info("solver: order settled", "orderId", shortID(order.OrderID))
}
