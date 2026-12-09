package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/big"
	"math/rand"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

const maxRetries = 5
const retryBaseDelay = 2 * time.Second
const maxAssignmentRetries = 10 // max times solver waits for validator assignment
const assignmentRetryBase = 2 * time.Second

// SolverEngine manages the order lifecycle from the solver's perspective.
type SolverEngine struct {
	settlementWG         sync.WaitGroup
	settlementClosing    bool
	validator            *ValidatorEngine
	settlementMu         sync.Mutex
	sourceSettlementTxMu sync.Mutex
	settlementInFlight   map[string]bool
	batchRequests        map[string]bool
	settlementWake       chan struct{}
	cfg                  DualPathNodeConfig
	store                *Store

	// Chain clients (shared with ValidatorEngine)
	sourceClient       *ethclient.Client
	destinationClients map[uint64]*ethclient.Client

	// Contract bindings
	orderBook      *OrderBookContract
	fillVaults     map[uint64]*FillVaultContract
	solverRegistry *SolverRegistryContract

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

	ctx context.Context
}

func NewSolverEngine(
	cfg DualPathNodeConfig,
	store *Store,
	sourceClient *ethclient.Client,
	destinationClients map[uint64]*ethclient.Client,
	orderBook *OrderBookContract,
	fillVaults map[uint64]*FillVaultContract,
	solverRegistry *SolverRegistryContract,
	privateKey *ecdsa.PrivateKey,
	fromAddr common.Address,
	ctx context.Context,
) *SolverEngine {
	discount := cfg.DiscountBps
	if discount == 0 {
		discount = 500 // 默认 5%
	}

	return &SolverEngine{
		settlementWake:     make(chan struct{}, 1),
		cfg:                cfg,
		store:              store,
		sourceClient:       sourceClient,
		destinationClients: destinationClients,
		orderBook:          orderBook,
		fillVaults:         fillVaults,
		solverRegistry:     solverRegistry,
		privateKey:         privateKey,
		fromAddr:           fromAddr,
		discountBps:        discount,
		orderQueue:         make(chan string, 1000),
		ctx:                ctx,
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
	se.settlementWG.Add(1)
	go se.settlementLoop()
}

// VerifyOnChainRegistration checks that the local config's destination chains match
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

	// Check each configured destination chain
	onChainChains := make(map[uint64]bool)
	missingOnChain := make([]uint64, 0)

	for _, tc := range se.cfg.DestinationChains {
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
		slog.Warn("solver: configured destination chains NOT registered on-chain — orders for these chains will be rejected",
			"missingChainIds", missingOnChain)
	}

	// Check if there are on-chain registrations for chains NOT in local config
	for _, tc := range se.cfg.DestinationChains {
		if onChainChains[tc.ChainID] {
			slog.Info("solver: chain support confirmed",
				"chainId", tc.ChainID,
				"name", tc.Name,
			)
		}
	}
}

// SyncCapacity updates the solver's on-chain service capacity (SolverRegistry.capacity)
// to match its actual available liquidity on each destination chain.
// This implements the blueprint's "solver预先在交易合约登记可服务额度" as an active,
// self-managed declaration rather than a fire-and-forget registration value.
func (se *SolverEngine) SyncCapacity() {
	srcChainID := new(big.Int).SetUint64(se.cfg.SourceChain.ChainID)

	for _, tc := range se.cfg.DestinationChains {
		chainID := tc.ChainID

		// Read current on-chain capacity
		onChainCap, err := se.solverRegistry.GetSolverCapacity(se.fromAddr, chainID)
		if err != nil {
			slog.Warn("solver: get on-chain capacity", "chainId", chainID, "error", err)
			continue
		}

		// Determine actual available liquidity
		// For native token: check EOA balance on destination chain
		// For ERC20: check FillVault balance (in a real multi-token setup, sum all tokens)
		destinationClient, ok := se.destinationClients[chainID]
		if !ok {
			continue
		}
		actualBalance, err := destinationClient.BalanceAt(se.ctx, se.fromAddr, nil)
		if err != nil {
			slog.Warn("solver: get destination chain balance", "chainId", chainID, "error", err)
			continue
		}

		// Only update if significantly different (>10% change or >0.01 ETH diff)
		diff := new(big.Int).Sub(actualBalance, onChainCap)
		diffAbs := new(big.Int).Abs(diff)
		threshold := new(big.Int).Div(onChainCap, big.NewInt(10))     // 10% threshold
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

	// 2026-10-24: ????????????????????????????????
	if se.discountBps > 0 {
		if dtx, derr := se.solverRegistry.SetDiscount(opts, big.NewInt(se.discountBps)); derr != nil {
			slog.Warn("solver: setDiscount failed", "discountBps", se.discountBps, "error", derr)
		} else {
			slog.Info("solver: discount registered on-chain",
				"discountBps", se.discountBps, "tx", dtx.Hash().Hex()[:20]+"...")
		}
	}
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
		confirmations := uint64(0)
		if currentBlock >= order.SourceBlock {
			confirmations = currentBlock - order.SourceBlock
		}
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

		// 2026-10-27 (P0-1): 认领签名改用独立 structType Claim，
		// 不再复用结算 preimage（旧实现把 discountBps 塞进 fillTxHash 槽位）。
		sigHex, err := se.cfg.SignClaimHex(se.privateKey,
			order.OrderID, se.fromAddr.Hex(), uint64(se.discountBps))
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

		// ===== 填单与结算解耦（S-2，由 DUALPATH_SELF_FILL 控制，默认关闭）=====
		// 目标：把填单从"验证者选出赢家 + 门限签名 + assignSolver 落链"之后解放出来，
		// 使 T_exec 少一个出块周期。
		// 注：2026-10-14 此处曾记"结算成功率掉到 2/5（assignSolver 不落链）"，
		// 但 2026-10-24 的 S-3 已补上 M+1 门限的未指派 fallback（见 doSettleWithProof），
		// 该历史结论已过期。开启前请按 selfFillEnabled 定义处的 R1/R2 实测。
		if selfFillEnabled {
			go func(oid string) {
				if d := time.Duration(se.solverRankFor(oid)) * selfFillStepMs * time.Millisecond; d > 0 {
					select {
					case <-se.ctx.Done():
						return
					case <-time.After(d):
					}
				}
				se.OnSolverAssigned(oid)
			}(order.OrderID)
		}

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
		// 2026-11-23 stateless: the election is no longer recorded on chain, so there
		// is no assignment to poll. The winner learns it won from the committee
		// assignment certificate (ValidatorEngine.onSolverAssigned). Reaching here
		// means that certificate has not been assembled yet: retry.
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
		// 已被验证者网络指派（in-process 通知 / 链上确认）→ 进入填单。
		// 2026-10-14 latency fix：这里必须传 skipJitter=true。
		// 原实现调用 se.doFill(order) 时没传该参数，于是即便"已由网络指派"也仍然施加
		// rand.Intn(3000) ms 的随机抖动（均值 1.5 s）——与 doFill 内注释"skip if assigned
		// by validator network"矛盾。实测该抖动是"指派 → 发填单"那 0.59 s 的来源，
		// 且让 T_exec 多出 0–3 s 的随机量。网络已唯一确定赢家，不存在需要靠抖动避免的碰撞。
		slog.Info("solver: assigned, proceeding to fill", "orderId", shortID(order.OrderID))
		se.doFill(order, true)
		return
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
	if se.cfg.Committee != nil {
		if e := se.acceptV2Proof(orderID, proofHex); e != nil {
			slog.Debug("V2 settlement proof deferred", "order", shortID(orderID), "error", e)
		}
		return
	}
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
		// 2026-10-24: only a strictly larger signature set counts as non-duplicate.
		newSigs := (len(strings.TrimPrefix(proofHex, "0x")) / 2) / 65
		oldSigs := (len(strings.TrimPrefix(order.Signature, "0x")) / 2) / 65
		if newSigs > oldSigs {
			slog.Info("solver: accepting expanded settlement proof",
				"orderId", shortID(order.OrderID), "oldSigs", oldSigs, "newSigs", newSigs)
			break
		}
		slog.Info("solver: proof already received, skipping duplicate",
			"orderId", shortID(orderID), "status", order.Status)
		return
	case StatusSettled, StatusSettleIncluded, StatusFailed:
		// Terminal state — skip.
		slog.Debug("solver: order in terminal state, skipping proof",
			"orderId", shortID(orderID), "status", order.Status)
		return
	}

	slog.Info("[OVERHEAD] proof_delivered", "orderId", shortID(orderID), "ts", time.Now().UnixMicro())

	// 2026-10-07: 只有满门限的证书才提交 verifyOrder。
	// 填单提前到锁块+5s 后，结算阶段会比验证者聚合完证书更早到达：实测收到一份尚未满 M
	// 签名的证明就发出 verifyOrder，链上 require(valid) revert，订单停在 Locked（用户资金安全，
	// 但 solver 无法结算）。此处在本地先按门限过滤，等完整证书（本地抽取或对端再推）到来。
	sigCount := len(strings.TrimPrefix(proofHex, "0x")) / 130 // 每签名 65 字节 = 130 hex 字符
	if uint64(sigCount) < se.cfg.Threshold {
		slog.Info("solver: settlement proof below threshold, waiting for full certificate",
			"orderId", shortID(orderID), "sigs", sigCount, "need", se.cfg.Threshold)
		return
	}

	slog.Info("solver: settlement proof received, persisting and starting settlement",
		"orderId", shortID(orderID),
		"status", order.Status,
		"sigs", sigCount,
	)

	// Persist the signature BEFORE settlement so crash recovery can resume.
	se.store.UpdateStatus(order.OrderID, StatusAwaitingSig, map[string]interface{}{
		"signature": proofHex,
	})
	order.Signature = proofHex
	order.Status = StatusAwaitingSig

	se.doSettleWithProof(order, proofHex)
}

// selfFillEnabled 控制"填单与结算解耦"：中选 solver 收到链下门限指派证书后立即填单，
// 不等 assignSolver 落块。开启后 T_exec 少一个出块周期（这就是 S-2）。
//
// 历史（2026-10-25 重写；原注释因编码损坏已不可读）：
//
//	· 2026-10-14 首次实现。当时实测 T_exec 7.0→5.0 s，但结算成功率 5/5→2/5，
//	  原因是引擎硬等 assignSolver 落块，落不了链就永久卡在 Locked。
//	· 2026-10-24 S-3 补了兜底：订单未被指派时，只要证书达到 M+1 门限
//	  （HighThreshold()）即可走 verifyAndSettle 的未指派 fallback 就地结算；
//	  提交前先 eth_call 模拟，失败每 2 s 重试、最多 15 次，再退回 FILLED 重新入队。
//	  见 doSettleWithProof 的 hasHighQuorum / unassignedHighQuorum 分支。
//
// **因此 2026-10-14 那个 "2/5" 不能再作为关闭本开关的依据** —— 该测量早于 S-3。
// 开启前必须实测的残留风险：
//
//	R1 兜底需 M+1 个签名。若只有基准门限 M 个验证者在线、且指派始终未落链，
//	   则 assignedToSelf 与 unassignedHighQuorum 同时为假 → 30 s 后仍会卡住。
//	R2 兜底窗口 15×2 s ≈ 30 s，12 s 出块下只覆盖 2.5 个块。
//
// 打开方式（便于 A/B，不必改代码）：DUALPATH_SELF_FILL=1
var selfFillEnabled = os.Getenv("DUALPATH_SELF_FILL") == "1"

// selfFillStepMs 是确定性名次每落后一名的等待步长。
// 名次靠前的 solver 先填；靠后者等待后用 filledOrders 复核并放弃，避免重复花费 gas。
const selfFillStepMs = 120

// fillGasLimit 是填单交易使用的固定 gas 上限（B：跳过 estimateGas，省关键路径时间）
// 链上 OrderBook.Status 枚举（必须与合约保持一致，2026-10-25 起为 6 态）
// Locked(0) -> Claimed(1) -> Verified(2) -> Settled(3)；Cancelled(4) / Refunded(5) 为终态。
const (
	onChainLocked    uint8 = 0
	onChainClaimed   uint8 = 1
	onChainVerified  uint8 = 2
	onChainSettled   uint8 = 3
	onChainCancelled uint8 = 4
	onChainRefunded  uint8 = 5
)

const fillGasLimit = 300000

// solverRankFor 计算本节点在活跃 solver 集合中的确定性名次：
// 按 H(orderId ‖ addr ‖ stake) 升序排列，返回本节点的下标（0 = 第一名）。
// 所有节点读同一份 SolverRegistry 数据，因此得到同一份排序。
// 读失败时返回 0（立即填单）——填单的唯一性最终由 FillVault 的 write-once 保证。
func (se *SolverEngine) solverRankFor(orderID string) int {
	all, stakes, _, err := se.solverRegistry.GetAllActiveSolvers()
	if err != nil || len(all) == 0 {
		return 0
	}
	oid := common.HexToHash(orderID)
	type entry struct {
		addr common.Address
		w    *big.Int
	}
	es := make([]entry, 0, len(all))
	for i, a := range all {
		var stake *big.Int
		if i < len(stakes) && stakes[i] != nil {
			stake = stakes[i]
		} else {
			stake = big.NewInt(0)
		}
		raw := make([]byte, 0, 96)
		raw = append(raw, oid.Bytes()...)
		raw = append(raw, a.Bytes()...)
		raw = append(raw, common.BigToHash(stake).Bytes()...)
		es = append(es, entry{addr: a, w: new(big.Int).SetBytes(crypto.Keccak256(raw))})
	}
	sort.Slice(es, func(i, j int) bool {
		if c := es[i].w.Cmp(es[j].w); c != 0 {
			return c < 0
		}
		return es[i].addr.Hex() < es[j].addr.Hex()
	})
	for i, e := range es {
		if e.addr == se.fromAddr {
			return i
		}
	}
	return len(es) - 1
}

// NotifyAssignedIfUnfilled is the network-facing entry for "you have been assigned".
// 2026-10-24 (A-fix): 直接用 OnSolverAssigned 会出问题 —— 对已 FILLED 的订单，
// OnSolverAssigned 会落到 case StatusFilled 并调用 doSettleWithProof，
// 于是"推送"和"结算证明送达"两条路径各发一次 verifyAndSettle：
// 第二笔必然 revert（订单已 Settled），并且占掉同一账户的 nonce，
// 把后续订单的填单交易顶到下一个出块边界之后（实测 T_exec 被拖到 37 s）。
// 因此推送入口只允许触发"填单"，订单一旦进入填单之后的状态就直接忽略。
func (se *SolverEngine) NotifyAssignedIfUnfilled(orderID string) {
	order, err := se.store.GetOrder(orderID)
	if err != nil || order == nil {
		return
	}
	switch order.Status {
	case StatusFilled, StatusSettling, StatusSettleIncluded, StatusSettled, StatusFailed, StatusRejected:
		slog.Debug("solver: assignment notify ignored (already past fill)",
			"orderId", shortID(orderID), "status", order.Status)
		return
	}
	se.OnSolverAssigned(orderID)
}

// OnSolverAssigned is called by ValidatorEngine when this node is deterministically
// selected as the solver. The order is enqueued directly to fill (skipping claim).
//
// 2026-10-07: 授权条件放宽 —— 论文 §5 明确允许 "The selected solver observes the on-chain
// assignment (or receives a direct in-process notification if it is also a validator node)
// and proceeds to fill"。本回调正是那条 in-process 通知（验证者门限签名达成、assignSolver
// 交易刚发出时触发，实测在锁块 +5.2s）。原实现只接受 StatusPending，而订单此时通常已是
// StatusClaimed（本节点 +1s 就已 gossip 认领），于是静默返回、只能退避轮询等链上
// assignSolver 落块，白等一个块（+20.2s 才发 fill → k=2）。现允许 PENDING/ASSESSING/CLAIMED 进入填单。
func (se *SolverEngine) OnSolverAssigned(orderID string) {
	slog.Info("solver: locally assigned by validator network",
		"orderId", shortID(orderID))

	order, err := se.store.GetOrder(orderID)
	if err != nil || order == nil {
		slog.Warn("solver: assigned order not found", "orderId", shortID(orderID))
		return
	}

	if order.Status != StatusPending && order.Status != StatusAssessing && order.Status != StatusClaimed {
		slog.Debug("solver: assigned order in non-fillable state",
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
	confirmations := uint64(0)
	if currentBlock >= order.SourceBlock {
		confirmations = currentBlock - order.SourceBlock
	}
	minConf := src.HighRiskConf
	if confirmations < minConf {
		return false, fmt.Sprintf("confirmations too low: %d < %d", confirmations, minConf)
	}

	// 2. Risk classification
	riskLevelName, profitMult := se.classifyRisk(confirmations)

	// 3. Query on-chain chain risk params
	chainRiskLevel, _, err := se.orderBook.GetChainRiskParams(order.DestinationChain)
	if err != nil {
		slog.Warn("cannot query chain risk params, using defaults",
			"chainId", order.DestinationChain, "error", err)
		chainRiskLevel = 2
	}
	onChainRiskNames := map[uint8]string{1: "极低风险", 2: "低风险", 3: "中风险", 4: "高风险"}

	// 4. Solver active check
	active, err := se.solverRegistry.IsActiveSolver(se.fromAddr)
	if err != nil || !active {
		return false, "solver not active"
	}

	// 5. Chain support
	supported, err := se.solverRegistry.IsChainSupported(se.fromAddr, order.DestinationChain)
	if err != nil || !supported {
		return false, fmt.Sprintf("chain %d not supported", order.DestinationChain)
	}

	// 6. Liquidity check
	amount := WeiToBig(order.Amount)
	isNative := order.Token == "0x0000000000000000000000000000000000000000"
	if destinationClient, ok := se.destinationClients[order.DestinationChain]; ok {
		if isNative {
			balance, err := destinationClient.BalanceAt(se.ctx, se.fromAddr, nil)
			if err != nil {
				return false, fmt.Sprintf("cannot check EOA balance: %v", err)
			}
			if balance.Cmp(amount) < 0 {
				return false, fmt.Sprintf("insufficient EOA balance: have %s, need %s", balance.String(), amount.String())
			}
		} else {
			tokenAddr := common.HexToAddress(order.Token)
			if fp, ok := se.fillVaults[order.DestinationChain]; ok {
				balance, err := fp.GetBalance(se.fromAddr, tokenAddr)
				if err != nil {
					return false, fmt.Sprintf("cannot check FillVault balance: %v", err)
				}
				if balance.Cmp(amount) < 0 {
					return false, fmt.Sprintf("insufficient FillVault balance: have %s, need %s", balance.String(), amount.String())
				}
			} else {
				return false, fmt.Sprintf("no FillVault for chain %d", order.DestinationChain)
			}
		}
	} else {
		return false, fmt.Sprintf("no target client for chain %d", order.DestinationChain)
	}

	// 7. Profitability
	effectiveMult := profitMult
	if float64(chainRiskLevel) > effectiveMult {
		effectiveMult = float64(chainRiskLevel)
	}

	fee := WeiToBig(order.Fee)
	gasCost := se.estimateGasCost(order.DestinationChain)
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

func (se *SolverEngine) estimateGasCost(destinationChainID uint64) *big.Int {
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
	if err := se.store.CheckChain(se.cfg.SourceChain.ChainID); err != nil {
		return
	}
	if err := se.store.CheckChain(order.DestinationChain); err != nil {
		return
	}
	ref, err := se.store.eventRef(order.OrderID, "lock")
	if err != nil {
		return
	}
	h, err := se.sourceClient.HeaderByNumber(se.ctx, new(big.Int).SetUint64(ref.BlockNumber))
	if err != nil || h.Hash() != common.HexToHash(ref.BlockHash) {
		return
	}
	if time.Now().Unix() > order.Timeout {
		return
	}
	destinationToken, err := se.cfg.destinationToken(order.DestinationChain, order.Token)
	if err != nil {
		slog.Error("fill token mapping", "error", err)
		return
	}
	orderID := common.HexToHash(order.OrderID)
	sourceTxHash := common.HexToHash(order.SourceTxHash)
	isNative := order.Token == "0x0000000000000000000000000000000000000000"
	amount := WeiToBig(order.Amount)
	chainID := new(big.Int).SetUint64(order.DestinationChain)

	fp, ok := se.fillVaults[order.DestinationChain]
	if !ok {
		se.store.UpdateStatus(order.OrderID, StatusFailed,
			map[string]interface{}{"error": fmt.Sprintf("no FillVault for chain %d", order.DestinationChain)})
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
		// 2026-10-27：抖动应为**出块间隔的一小部分**，不是写死 3 s。
		// 3 s 抖动 + 1.5 s 认领窗在 2 s 出块下会把垫付推迟整整一个块，
		// 实测跨链块时间差因此出现 1–5 s 的长尾（Across 是 1–2 s）。
		jitter := time.Duration(rand.Intn(400)) * time.Millisecond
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
		spent, e := se.orderBook.IsSpent(orderID)
		if e != nil {
			return e
		}
		if !canFillCurrentOrder(order, spent) {
			return fmt.Errorf("source order is already final; refusing prepayment")
		}
		if e := se.store.CheckChain(se.cfg.SourceChain.ChainID); e != nil {
			return e
		}
		if e := se.store.CheckChain(order.DestinationChain); e != nil {
			return e
		}
		opts, err := bind.NewKeyedTransactorWithChainID(se.privateKey, chainID)
		if err != nil {
			return err
		}
		opts.Context = se.ctx
		// 2026-10-24 (B): 用固定 gas limit，跳过每单一次的 estimateGas 往返
		// （本地实测 fillOrderETH ≈ 55k gas，300k 有足够余量）。
		// 这一步在"收到指派 → 发出填单"的关键路径上，省下的 100~300 ms
		// 常常正好决定能否赶上当前出块边界。
		opts.GasLimit = fillGasLimit

		terms, e := TermsFromOrder(order, se.fromAddr, [32]byte{})
		if e != nil {
			return e
		}
		boundTerms := committedFillTerms(se.cfg.SourceChain.ChainID, se.orderBook.Address(), terms)
		var tx *types.Transaction
		if isNative {
			opts.Value = amount
			tx, err = fp.FillCommittedETH(opts, orderID, boundTerms, sourceTxHash)
		} else {
			tx, err = fp.FillCommittedERC20(opts, orderID, boundTerms, common.HexToAddress(destinationToken), sourceTxHash)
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
	if se.cfg.Committee != nil {
		if e := se.acceptV2Proof(order.OrderID, proofHex); e != nil {
			slog.Debug("V2 settlement recovery deferred", "order", shortID(order.OrderID), "error", e)
		}
		return
	}
	if err := se.checkSettlementChains(order); err != nil {
		slog.Warn("settlement halted", "order", shortID(order.OrderID), "error", err)
		return
	}
	se.store.UpdateStatus(order.OrderID, StatusSettling, map[string]interface{}{"signature": proofHex})

	proof, err := hex.DecodeString(strings.TrimPrefix(proofHex, "0x"))
	if err != nil {
		slog.Error("solver: decode signature", "orderId", shortID(order.OrderID), "error", err)
		return
	}
	// V2 is the only settlement path: one settleOrder(orderId, terms, proof)
	// transaction. The old threshold-verifier flow is frozen in
	// backup/legacy-ecdsa-v1/ and is not reachable from the node any more.
	se.settleStateless(order, proof)
}

// settleStateless submits the committee certificate together with the terms rebuilt
// from the indexed lock. OrderBook re-derives the order id from those terms, so a
// wrong term set cannot settle; the payout goes to terms.Beneficiary, which the
// certificate signs. The submitter therefore has no discretion at all.
func (se *SolverEngine) settleStateless(order *StoredOrder, proof []byte) {
	orderID := common.HexToHash(order.OrderID)
	if e := se.store.CheckChain(se.cfg.SourceChain.ChainID); e != nil {
		slog.Warn("settlement halted", "order", shortID(order.OrderID), "error", e)
		return
	}
	terms, err := TermsFromOrder(order, se.fromAddr, common.HexToHash(order.FillTxHash))
	if err != nil {
		se.store.UpdateStatus(order.OrderID, StatusFailed, map[string]interface{}{"error": fmt.Sprintf("settlement terms: %v", err)})
		slog.Error("solver: cannot rebuild settlement terms", "orderId", shortID(order.OrderID), "error", err)
		return
	}
	if spent, e := se.orderBook.IsSpent(orderID); e == nil && spent {
		slog.Info("solver: order already final on chain", "orderId", shortID(order.OrderID))
		se.store.UpdateStatus(order.OrderID, StatusSettled, map[string]interface{}{"settledAt": time.Now().Unix()})
		return
	}
	to := se.orderBook.Address()
	callData, err := se.orderBook.ABI().Pack("settleOrder", orderID, terms, proof)
	if err != nil {
		slog.Error("solver: pack settleOrder", "orderId", shortID(order.OrderID), "error", err)
		return
	}
	if _, simErr := se.sourceClient.CallContract(se.ctx, ethereum.CallMsg{From: se.fromAddr, To: &to, Data: callData}, nil); simErr != nil {
		// Usually a certificate that does not yet meet the raised quorum, or a fill
		// anchor the observer has not stored. Retry later instead of paying for a revert.
		se.store.UpdateStatus(order.OrderID, StatusFilled, map[string]interface{}{"error": fmt.Sprintf("settle simulation: %v", simErr)})
		slog.Warn("solver: settle simulation reverted", "orderId", shortID(order.OrderID), "reason", simErr.Error())
		time.AfterFunc(5*time.Second, func() {
			select {
			case se.orderQueue <- order.OrderID:
			default:
			}
		})
		return
	}
	srcChainID := new(big.Int).SetUint64(se.cfg.SourceChain.ChainID)
	var txHash common.Hash
	err = Retry(maxRetries, retryBaseDelay, func() error {
		opts, err := bind.NewKeyedTransactorWithChainID(se.privateKey, srcChainID)
		if err != nil {
			return err
		}
		opts.Context = se.ctx
		se.sourceSettlementTxMu.Lock()
		tx, err := se.orderBook.SettleOrder(opts, orderID, terms, proof)
		se.sourceSettlementTxMu.Unlock()
		if err != nil {
			if IsRetryable(err) {
				return err
			}
			return fmt.Errorf("non-retryable: %w", err)
		}
		txHash = tx.Hash()
		if err := se.store.recordSettlementBroadcast([]string{order.OrderID}, txHash); err != nil {
			return err
		}
		slog.Info("solver: settleOrder tx sent", "orderId", shortID(order.OrderID), "tx", txHash.Hex())
		return nil
	})
	if err != nil {
		se.store.UpdateStatus(order.OrderID, StatusFailed, map[string]interface{}{"error": fmt.Sprintf("settleOrder: %v", err)})
		slog.Error("solver: settleOrder failed", "orderId", shortID(order.OrderID), "error", err)
		return
	}
	receipt, err := se.orderBook.WaitForReceipt(se.ctx, txHash)
	if err != nil || receipt.Status != types.ReceiptStatusSuccessful {
		se.store.UpdateStatus(order.OrderID, StatusFilled, map[string]interface{}{"error": "settleOrder reverted"})
		slog.Error("solver: settleOrder reverted", "orderId", shortID(order.OrderID),
			"tx", txHash.Hex(), "receiptStatus", receiptStatus(receipt), "waitErr", err)
		time.AfterFunc(5*time.Second, func() {
			select {
			case se.orderQueue <- order.OrderID:
			default:
			}
		})
		return
	}
	se.store.UpdateStatus(order.OrderID, StatusSettleIncluded, map[string]interface{}{
		"settleTxHash": txHash.Hex(),
		"settledAt":    time.Now().Unix(),
	})
	slog.Info("solver: order settled", "orderId", shortID(order.OrderID), "tx", txHash.Hex())
}
