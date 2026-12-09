package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// ValidatorEngine manages event observation, lock-fill matching, fast-path winner
// confirmation, and gossip+threshold-sig for settlement certification.
//
// The key architectural change from the old validator_service is:
// proofs are NOT pushed via HTTP to solvers. Instead, the OnBlockDecided callback
// checks if a settled cert belongs to the local solver and extracts the proof locally.
type ValidatorEngine struct {
	cfg       DualPathNodeConfig
	committee *committeeClient
	store     *Store

	// Chain clients (shared with SolverEngine)
	sourceClient       *ethclient.Client
	destinationClients map[uint64]*ethclient.Client

	// Contract ABIs (for event parsing)
	orderBookInfo  *OrderBookContract
	solverRegistry *SolverRegistryContract
	fillVaultInfos map[uint64]*FillVaultContract

	// Identity
	privateKey *ecdsa.PrivateKey
	fromAddr   common.Address

	// Validator set: address (lowercase hex) 鈫?validator index
	validatorSet map[string]uint64

	// Pending unmatched events
	pendingLockIDs map[string]bool
	pendingFillIDs map[string]bool

	// Claim-based solver selection: solvers opt-in after risk assessment,
	// validators collect claims, then select the best from among claimants.
	pendingClaims   map[string]map[string]*OrderClaim // orderId 鈫?solverAddr 鈫?claim
	claimWindowOpen map[string]int64                  // orderId 鈫?windowStartUnixMs
	claimsMu        sync.Mutex
	// 2026-10-14: 最近一次 claim 到达时刻（orderId → unix ms）。
	// 用它做"静默判定"：claims 停止到达后再等 quietMs 才关闭窗口，
	// 取代"第一个 claim 到达 + 固定等待"——后者会让各验证者看到不同的 claim 子集，
	// 选出的赢家不一致，门限签名永远凑不齐同一个赢家，assignSolver 因此不落链。
	claimLastAt map[string]int64

	// Winner selection: validators sign the selected winner (reuses SolverAssignment gossip)
	selectionSigs map[string]map[string]*assignmentState // orderId 鈫?assignmentState
	selectionMu   sync.Mutex

	// Fast path: winner confirmation signatures
	fastPathSigs map[string]map[string]string // orderId 鈫?signerAddr 鈫?sigHex
	fastPathMu   sync.Mutex

	// Settlement proof: gossip + threshold signatures (replaces HotStuff BFT)
	settlementSigs map[string]*settlementSigState // orderId 鈫?state
	settlementMu   sync.Mutex

	// Callback to solver engine when this node is assigned
	onSolverAssigned func(orderID string)

	// Callback to solver engine for proof delivery
	onSettlementProofReady func(orderID, proofHex string)

	// Callback for outbound P2P communication (wired by DualPathNode)
	broadcastFastPathSigFn func(orderID, winner, sigHex string)

	// Local endpoint cache: used as fallback in matchAndOffer when on-chain
	// GetSolverEndpoint returns empty (registration TX not yet confirmed, ~12s delay).
	localEndpointFn func() string

	mu  sync.Mutex
	ctx context.Context
	wg  sync.WaitGroup
}

func NewValidatorEngine(
	cfg DualPathNodeConfig,
	store *Store,
	sourceClient *ethclient.Client,
	destinationClients map[uint64]*ethclient.Client,
	orderBook *OrderBookContract,
	solverRegistry *SolverRegistryContract,
	fillVaults map[uint64]*FillVaultContract,
	privateKey *ecdsa.PrivateKey,
	fromAddr common.Address,
	ctx context.Context,
) (*ValidatorEngine, error) {
	// Build validator set from self + peers
	validatorSet := make(map[string]uint64)
	validatorSet[strings.ToLower(fromAddr.Hex())] = 1 // 1-based
	for _, p := range cfg.Peers {
		if p.ValidatorIndex > 0 {
			validatorSet[strings.ToLower(p.Address)] = p.ValidatorIndex
		}
	}

	ve := &ValidatorEngine{
		cfg:                cfg,
		store:              store,
		sourceClient:       sourceClient,
		destinationClients: destinationClients,
		orderBookInfo:      orderBook,
		solverRegistry:     solverRegistry,
		fillVaultInfos:     fillVaults,
		privateKey:         privateKey,
		fromAddr:           fromAddr,
		validatorSet:       validatorSet,
		pendingLockIDs:     make(map[string]bool),
		pendingFillIDs:     make(map[string]bool),
		pendingClaims:      make(map[string]map[string]*OrderClaim),
		claimWindowOpen:    make(map[string]int64),
		claimLastAt:        make(map[string]int64),
		selectionSigs:      make(map[string]map[string]*assignmentState),
		fastPathSigs:       make(map[string]map[string]string),

		settlementSigs: make(map[string]*settlementSigState),
		ctx:            ctx,
	}

	if cfg.Committee != nil {
		var err error
		ve.committee, err = newCommitteeClient(ctx, cfg, sourceClient, fromAddr)
		if err != nil {
			return nil, err
		}
	}
	return ve, nil
}

// SetSettlementProofCallback registers the solver engine's proof handler.
func (ve *ValidatorEngine) SetSettlementProofCallback(cb func(orderID, proofHex string)) {
	ve.onSettlementProofReady = cb
}

// SetSolverAssignedCallback registers the callback when this node is assigned as solver.
func (ve *ValidatorEngine) SetSolverAssignedCallback(cb func(orderID string)) {
	ve.onSolverAssigned = cb
}

// SetLocalEndpointFn registers a callback that returns this node's solver endpoint.
// Used as a fallback in matchAndOffer when the on-chain endpoint hasn't confirmed yet.
func (ve *ValidatorEngine) SetLocalEndpointFn(fn func() string) {
	ve.localEndpointFn = fn
}

// SetFastPathSigCallback registers the outbound fast-path signature broadcast handler.
func (ve *ValidatorEngine) SetFastPathSigCallback(
	broadcastFastPathSig func(orderID, winner, sigHex string),
) {
	ve.broadcastFastPathSigFn = broadcastFastPathSig
}

// NotifyLock is called by the shared event indexer when a new OrderLocked event
// is detected. Opens the claim window 鈥?solvers who pass risk assessment will
// submit OrderClaims within the window. Validators collect claims and select winner.
func (ve *ValidatorEngine) NotifyLock(orderID string) {
	ve.mu.Lock()
	ve.pendingLockIDs[orderID] = true
	ve.mu.Unlock()
	// Open claim window: solvers opt-in after their own risk assessment.
	// Risk-averse solvers (high confirmation requirements) naturally claim later.
	if ve.cfg.SolverSelection != nil && ve.cfg.SolverSelection.Enabled {
		ve.claimsMu.Lock()
		ve.pendingClaims[orderID] = make(map[string]*OrderClaim)
		ve.claimWindowOpen[orderID] = time.Now().UnixMilli()
		ve.claimsMu.Unlock()
		slog.Info("validator: claim window opened", "orderId", shortID(orderID))
	}
}

// StoreFastPathSig stores a received fast-path winner confirmation signature.
// Used by the P2P HTTP handler.
func (ve *ValidatorEngine) StoreFastPathSig(orderID, signer, sigHex string) int {
	ve.fastPathMu.Lock()
	defer ve.fastPathMu.Unlock()
	if ve.fastPathSigs[orderID] == nil {
		ve.fastPathSigs[orderID] = make(map[string]string)
	}
	ve.fastPathSigs[orderID][strings.ToLower(signer)] = sigHex
	return len(ve.fastPathSigs[orderID])
}

// ========== Start / Stop ==========

func (ve *ValidatorEngine) Start() error {
	if ve.committee != nil {
		ve.wg.Add(1)
		go ve.committeeLoop()
	}
	slog.Info("validator engine starting", "address", ve.fromAddr.Hex())

	// Recover pending events
	locks, _ := ve.store.GetPendingLocks()
	for _, l := range locks {
		ve.pendingLockIDs[l.OrderID] = true
	}
	fills, _ := ve.store.GetPendingFills()
	for _, f := range fills {
		ve.pendingFillIDs[f.OrderID] = true
	}
	slog.Info("validator: recovered pending", "locks", len(locks), "fills", len(fills))

	// Destination chain event listeners (source chain events are fed by shared indexer via NotifyLock)
	for chainID := range ve.destinationClients {
		ve.wg.Add(1)
		go ve.listenDestinationEvents(chainID)
	}

	// Matching engine
	ve.wg.Add(1)
	go ve.matchLoop()

	// 2026-10-25: 已移除 "Fast path: ClaimFinalized 监听 + confirmWinner 提交" 两个 loop。
	// 原因：OrderBook 在合并结算改造中删除了 ClaimFinalized 事件，这两个 loop 读的是
	// ABI 里不存在的 event（拿到零哈希），因此永远匹配不到日志 —— winnerConfirmed
	// 在生产中恒为 false，用户可在"已垫付但证书未落链"的窗口内 refund（P0-3）。
	// 现在 winnerConfirmed 由 OrderBook.assignSolver 直接写入，快速路径已无必要。
	// 下面保留 listenSourceClaimFinalized/fastPathLoop/trySubmitConfirmWinner/submitConfirmWinner
	// 的函数体仅作历史对照，不再启动。

	// Solver selection: claim-based (solvers opt-in after risk assessment)
	if ve.cfg.SolverSelection != nil && ve.cfg.SolverSelection.Enabled {
		ve.wg.Add(1)
		go ve.claimCollectionLoop()

		ve.wg.Add(1)
		go ve.selectionSubmitLoop()

		slog.Info("validator: claim-based solver selection enabled",
			"claimWindowMs", ve.cfg.SolverSelection.ClaimWindowMs,
			"minStake", ve.cfg.SolverSelection.MinStakeForSelection,
			"minRep", ve.cfg.SolverSelection.MinReputation,
		)
	}

	// Settlement proof submission: gossip + threshold signatures
	ve.wg.Add(1)
	go ve.settlementSubmitLoop()

	slog.Info("validator engine started",
		"validatorSetSize", len(ve.validatorSet),
		"settlement", "gossip+threshold",
	)
	return nil
}

func (ve *ValidatorEngine) Stop() {
	slog.Info("validator engine stopping")
	ve.wg.Wait()
	slog.Info("validator engine stopped")
}

// headEvents returns a channel of new-block notifications.
//
// 2026-10-14 latency fix: every on-chain listener used to be a 2 s polling ticker.
// That is hidden by a 12 s block interval, but on a 2 s chain each poll costs almost
// a full interval. We now subscribe to new heads and fall back to polling only when
// subscriptions are unavailable (e.g. the in-process simulated backend).
func headEvents(ctx context.Context, client *ethclient.Client, fallback time.Duration) (<-chan *types.Header, func()) {
	out := make(chan *types.Header, 32)
	if sub, err := client.SubscribeNewHead(ctx, out); err == nil {
		return out, sub.Unsubscribe
	} else {
		slog.Warn("subscribe new head failed, falling back to polling", "error", err, "interval", fallback)
	}

	ch := make(chan *types.Header, 1)
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(fallback)
		defer t.Stop()
		defer close(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-t.C:
				if h, err := client.HeaderByNumber(ctx, nil); err == nil && h != nil {
					select {
					case ch <- h:
					default:
					}
				}
			}
		}
	}()
	return ch, func() { close(stop) }
}

func (ve *ValidatorEngine) listenDestinationEvents(chainID uint64) {
	defer ve.wg.Done()

	client := ve.destinationClients[chainID]
	fp := ve.fillVaultInfos[chainID]

	heads, stop := headEvents(ve.ctx, client, 2*time.Second)
	defer stop()

	for {
		select {
		case <-ve.ctx.Done():
			return
		case _, ok := <-heads:
			if !ok {
				return
			}
			ve.pollDestinationEvents(chainID, client, fp)
		}
	}
}

func (ve *ValidatorEngine) pollDestinationEvents(chainID uint64, client *ethclient.Client, fp *FillVaultContract) {
	chain, ok := ve.cfg.chainConfig(chainID)
	if !ok {
		return
	}
	err := scanCanonical(ve.ctx, ve.store, client, chain, fp.address, fp.ABI().Events["OrderFilled"].ID,
		func(l types.Log) (observedEvent, error) {
			ev, err := ParseOrderFilled(fp.ABI(), l)
			if err != nil {
				return observedEvent{}, err
			}
			fill := &StoredFill{OrderID: ev.OrderID, Solver: ev.Solver, Token: ev.Token, Amount: ev.Amount.String(), Recipient: ev.Recipient, SourceChainID: ev.SourceChainID, FillTxHash: ev.FillTxHash, FillBlock: ev.BlockNum, FillTx: ev.TxHash, CreatedAt: time.Now().Unix()}
			return observedEvent{Kind: "fill", OrderID: ev.OrderID, Fill: fill}, nil
		}, func(e observedEvent) {
			ve.mu.Lock()
			ve.pendingFillIDs[e.OrderID] = true
			ve.pendingLockIDs[e.OrderID] = true
			ve.mu.Unlock()
		})
	if err != nil {
		slog.Warn("destination observer", "chain", chainID, "error", err)
	}
}

// ========== Match Loop ==========

func (ve *ValidatorEngine) matchLoop() {
	defer ve.wg.Done()
	// 100 ms（原 3 s）：匹配只在本地 map 上做，收紧粒度几乎零成本，却是 T_settle 的主要串行段
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ve.ctx.Done():
			return
		case <-ticker.C:
			ve.matchAndOffer()
		}
	}
}

func (ve *ValidatorEngine) matchAndOffer() {
	ve.mu.Lock()
	var matchedIDs []string
	for id := range ve.pendingLockIDs {
		if ve.pendingFillIDs[id] {
			matchedIDs = append(matchedIDs, id)
		}
	}
	ve.mu.Unlock()

	for _, orderID := range matchedIDs {
		lock, _ := ve.store.GetLock(orderID)
		fill, _ := ve.store.GetFill(orderID)
		if lock == nil || fill == nil {
			continue
		}

		if !ve.verifyMatch(lock, fill) {
			slog.Warn("validator: match failed", "orderId", shortID(orderID))
			continue
		}

		slog.Info("[OVERHEAD] match_complete", "orderId", shortID(orderID), "ts", time.Now().UnixMicro())
		slog.Info("validator: match verified, signing settlement",
			"orderId", shortID(orderID),
			"lockAmt", lock.Amount,
			"fillAmt", fill.Amount,
		)

		// Read solver endpoint for proof delivery.
		// If the on-chain registration hasn't confirmed yet (~12s delay after startup),
		// fall back to the locally cached endpoint when the solver is our own node.
		var endpoint string
		if ve.solverRegistry != nil {
			ep, err := ve.solverRegistry.GetSolverEndpoint(common.HexToAddress(fill.Solver))
			if err == nil && ep != "" {
				endpoint = ep
			}
		}
		// Fallback: use locally cached endpoint for self-solver (immediately available,
		// not dependent on on-chain registration TX confirmation).
		if endpoint == "" && ve.localEndpointFn != nil &&
			strings.EqualFold(fill.Solver, ve.fromAddr.Hex()) {
			endpoint = ve.localEndpointFn()
			if endpoint != "" {
				slog.Debug("validator: using local endpoint cache as fallback",
					"orderId", shortID(orderID), "endpoint", endpoint)
			}
		}

		// Create settlement cert for threshold signature
		cert := SettlementCert{
			OrderID:    fill.OrderID,
			Solver:     fill.Solver,
			FillTxHash: fill.FillTxHash,
			LockAmount: lock.Amount,
			FillAmount: fill.Amount,
			User:       lock.User,
			Recipient:  lock.Recipient,
			// 2026-10-27 (P0-1): bind the *source-chain* recipient (bytes32) and the
			// destination chain id, not the destination-chain fill fields. The
			// verifier recomputes the digest from the order struct, so the signer
			// must commit to exactly those values.
			DestinationChain: lock.DestinationChain,
			Endpoint:         endpoint,
		}

		if !ve.signAndGossipSettlement(cert) {
			continue
		}
		if err := ve.store.MarkLockVerified(orderID); err != nil {
			slog.Error("persist lock decision", "error", err)
			continue
		}
		if err := ve.store.MarkFillVerified(orderID); err != nil {
			slog.Error("persist fill decision", "error", err)
			continue
		}

		ve.mu.Lock()
		delete(ve.pendingLockIDs, orderID)
		delete(ve.pendingFillIDs, orderID)
		ve.mu.Unlock()

		// Immediately sign and gossip 鈥?no HotStuff leader/proposal/vote cycle.
		// Settlement proofs use the same gossip+threshold pattern as solver assignment.
	}
}

// verifyMatch checks that lock and fill amounts match, and that recipient + destination chain are consistent.
func (ve *ValidatorEngine) verifyMatch(lock *StoredLock, fill *StoredFill) bool {
	if lock.OrderID != fill.OrderID || lock.Amount != fill.Amount || fill.SourceChainID != ve.cfg.SourceChain.ChainID {
		return false
	}
	if common.HexToHash(lock.Recipient) != common.BytesToHash(common.HexToAddress(fill.Recipient).Bytes()) {
		return false
	}
	ref, err := ve.store.eventRef(lock.OrderID, "fill")
	if err != nil {
		return false
	}
	if ref.ChainID != lock.DestinationChain || !strings.EqualFold(ref.Contract, ve.cfg.Contracts.FillVaults[ref.ChainID]) {
		return false
	}
	order, err := ve.store.GetOrder(lock.OrderID)
	if err != nil || order == nil {
		return false
	}
	token, err := ve.cfg.destinationToken(lock.DestinationChain, order.Token)
	if err != nil {
		return false
	}
	return strings.EqualFold(token, fill.Token)
}

// ========== Settlement Proof: Gossip + Threshold Signatures ==========
// Replaces the HotStuff BFT consensus layer. Validators independently verify
// each lock+fill match, sign the settlement message, and gossip signatures.
// When threshold signatures are collected, the proof is pushed to the solver.

// signAndGossipSettlement signs the settlement digest for a matched lock-fill pair
// and gossips the signature to all peer validators.
//
// 2026-10-25: 只有治理白名单内的验证者才签名。未获批准节点仍可跑 SolverEngine
// （无许可接单垫付），但它的签名在链上不计入门限，因此没必要广播 ——
// 否则证书里混入无效签名会让"看起来 M 个"实际不足 M。
//
// 2026-10-27 (P0-2): 受益方**不签自己的单**。链上已有弃权约束（ThresholdSigVerifier
// 跳过 solver 的签名），链下也必须一致：否则一个 N=5/M=3 的集合，赢家自己也签，
// 证书里"看起来 3 个"，链上只算 2 个，结算白白失败一次。这里直接跳过，
// trySubmitSettlementProofs 里还会再过滤一遍。
func (ve *ValidatorEngine) signAndGossipSettlement(cert SettlementCert) bool {
	if err := ve.checkSettlementFinality(cert.OrderID); err != nil {
		return false
	}
	if ve.cfg.Committee != nil {
		return ve.signV2Settlement(cert)
	}
	if !ve.isSelfValidator() {
		slog.Debug("validator: skip signing, not a governance-approved validator",
			"orderId", shortID(cert.OrderID), "self", ve.fromAddr.Hex()[:10])
		return false
	}
	if strings.EqualFold(cert.Solver, ve.fromAddr.Hex()) {
		slog.Debug("validator: abstain from signing own settlement certificate",
			"orderId", shortID(cert.OrderID), "self", ve.fromAddr.Hex()[:10])
		return false
	}

	// 2026-10-27 (P0-1): 签名覆盖的是**观测到的 fill 金额**（fill.Amount），而不是
	// 源链订单金额。两者在 verifyMatch 通过时相等，但语义不同：
	//   · 签 fill.Amount ⇒ 证书声明"我看到有人垫付了这么多"，
	//     OrderBook 用 order.amount 重算摘要，于是"粉尘填充"（1 wei）即使拿到门限
	//     签名也会在链上验签失败 —— 金额一致性从链下规则升级为密码学约束。
	//   · 签 order.amount ⇒ 证书只声明"订单条款如此"，金额一致性仍全靠链下。
	amount, ok := new(big.Int).SetString(cert.FillAmount, 10)
	if !ok {
		slog.Error("validator: bad fill amount in settlement cert",
			"orderId", shortID(cert.OrderID), "amount", cert.FillAmount)
		return false
	}
	terms := SettlementTerms{
		OrderID:            cert.OrderID,
		Solver:             cert.Solver,
		FillTxHash:         cert.FillTxHash,
		Amount:             amount,
		Recipient:          cert.Recipient,
		DestinationChainID: cert.DestinationChain,
	}

	digest, err := ve.cfg.SettlementDigest(terms)
	if err != nil {
		return false
	}
	if err := ve.store.ReserveDecision(ve.cfg.Contracts.Verifier+":legacy:final:"+cert.OrderID, digest.Hex()); err != nil {
		slog.Error("settlement signing journal", "error", err)
		return false
	}
	sigHex, err := ve.cfg.SignSettlementHex(ve.privateKey, terms)
	if err != nil {
		slog.Error("validator: sign settlement", "orderId", shortID(cert.OrderID), "error", err)
		return false
	}

	// Store locally (counts toward threshold)
	count := ve.StoreSettlementSig(cert.OrderID, cert.Solver, cert.FillTxHash, cert.Endpoint,
		strings.ToLower(ve.fromAddr.Hex()), sigHex)

	slog.Info("[OVERHEAD] sign_complete", "orderId", shortID(cert.OrderID), "ts", time.Now().UnixMicro())
	slog.Info("validator: settlement signed",
		"orderId", shortID(cert.OrderID),
		"sigs", count, "need", ve.cfg.Threshold,
	)

	// Gossip to peers
	msg := SettlementSigMessage{
		OrderID:          cert.OrderID,
		Solver:           cert.Solver,
		FillTxHash:       cert.FillTxHash,
		Amount:           cert.FillAmount,
		Recipient:        cert.Recipient,
		DestinationChain: cert.DestinationChain,
		Endpoint:         cert.Endpoint,
		Signer:           ve.fromAddr.Hex(),
		Signature:        sigHex,
	}
	body, _ := json.Marshal(msg)
	for _, peer := range ve.cfg.Peers {
		go func(p PeerNode) {
			http.Post(fmt.Sprintf("%s/v1/settlement/signature", p.URL),
				"application/json", bytes.NewReader(body))
		}(peer)
	}
	return true
}

// isSelfValidator reports whether this node currently holds a governance-approved
// validator seat. Unapproved nodes still run a SolverEngine (solver participation
// is permissionless) but must not contribute settlement signatures.
func (ve *ValidatorEngine) isSelfValidator() bool {
	ok, err := ve.solverRegistry.IsValidator(ve.fromAddr)
	if err != nil {
		slog.Warn("validator: cannot query validator membership; treating self as non-validator",
			"error", err, "self", ve.fromAddr.Hex()[:10])
		return false
	}
	return ok
}

// filterValidatorSigs keeps only signatures whose signer is in the governance
// approved validator set. On-chain verification counts nothing else, so an
// unfiltered proof can contain M signatures yet still fall short of the threshold.
func (ve *ValidatorEngine) filterValidatorSigs(sigs map[string]string) (map[string]string, error) {
	validators, err := ve.solverRegistry.GetValidators()
	if err != nil {
		return nil, err
	}
	approved := make(map[string]bool, len(validators))
	for _, a := range validators {
		approved[strings.ToLower(a.Hex())] = true
	}
	out := make(map[string]string, len(sigs))
	for signer, sig := range sigs {
		if approved[strings.ToLower(signer)] {
			out[signer] = sig
		}
	}
	return out, nil
}

// StoreSettlementSig stores a received settlement signature and returns the new count.
func (ve *ValidatorEngine) StoreSettlementSig(orderID, solver, fillTxHash, endpoint, signer, sigHex string) int {
	ve.settlementMu.Lock()
	defer ve.settlementMu.Unlock()
	if ve.settlementSigs[orderID] == nil {
		ve.settlementSigs[orderID] = &settlementSigState{
			solver: solver, fillTxHash: fillTxHash, endpoint: endpoint,
			sigs: make(map[string]string),
		}
	}
	ve.settlementSigs[orderID].sigs[strings.ToLower(signer)] = sigHex
	slog.Info("[OVERHEAD] sig_received", "orderId", shortID(orderID), "signer", signer[:10], "count", len(ve.settlementSigs[orderID].sigs), "ts", time.Now().UnixMicro())
	return len(ve.settlementSigs[orderID].sigs)
}

// settlementSubmitLoop periodically checks if enough settlement signatures have been
// collected and submits the proof to the solver (local callback or HTTP push).
func (ve *ValidatorEngine) settlementSubmitLoop() {
	defer ve.wg.Done()
	// 100 ms（原 2 s）：签名收集在内存里完成，提交证明不应被轮询粒度拖住
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ve.ctx.Done():
			return
		case <-ticker.C:
			ve.trySubmitSettlementProofs()
		}
	}
}

func (ve *ValidatorEngine) trySubmitSettlementProofs() {
	if ve.committee != nil {
		return
	}
	ve.settlementMu.Lock()
	var ready []struct {
		orderID, solver, fillTxHash, endpoint string
		sigs                                  map[string]string
	}
	for orderID, state := range ve.settlementSigs {
		// 2026-10-24 (A): 只要签名集合比上次推送时**有增长**就再推一次，而不是攒够
		// threshold 就一次性推完并删除状态。原因：高门限路径（未指派 fallback、
		// 高价值订单的分层门限）需要 M+1 个签名，而旧实现只推 M 个，
		// 于是那些路径永远无法满足 —— 实测 S-3 因此形同虚设。
		if uint64(len(state.sigs)) >= ve.cfg.Threshold && len(state.sigs) > state.lastPushed {
			state.lastPushed = len(state.sigs)
			ready = append(ready, struct {
				orderID, solver, fillTxHash, endpoint string
				sigs                                  map[string]string
			}{orderID, state.solver, state.fillTxHash, state.endpoint, state.sigs})
		}
	}
	// 注意：这里不再 delete，避免后续到达的签名被丢弃；订单进入终态后由新状态覆盖。
	ve.settlementMu.Unlock()

	for _, item := range ready {
		// 2026-10-25: 只把治理白名单验证者的签名拼进证书。证书里的无效签名在链上
		// 会被跳过，会让"看起来够 M 个"实际不足 M，导致 verifyOrder 白跑一次。
		filtered, ferr := ve.filterValidatorSigs(item.sigs)
		if ferr != nil {
			slog.Warn("validator: cannot read validator set, skip proof build",
				"orderId", shortID(item.orderID), "error", ferr)
			continue
		}
		// 2026-10-27 (P0-2): 弃权约束的链下镜像 —— 受益方签名在链上不计入门限，
		// 这里也不计入"够不够 M 个"的判定，否则证书永远差一票。
		delete(filtered, strings.ToLower(item.solver))
		if uint64(len(filtered)) < ve.cfg.Threshold {
			slog.Debug("validator: not enough approved-validator signatures yet",
				"orderId", shortID(item.orderID), "approved", len(filtered), "need", ve.cfg.Threshold)
			continue
		}

		proofHex, err := BuildSettlementProofHex(filtered)
		if err != nil {
			slog.Warn("validator: build settlement proof", "orderId", shortID(item.orderID), "error", err)
			continue
		}

		// Deliver proof to solver: local callback or HTTP push
		if strings.EqualFold(item.solver, ve.fromAddr.Hex()) {
			slog.Info("[OVERHEAD] threshold_reached", "orderId", shortID(item.orderID), "sigs", len(filtered), "ts", time.Now().UnixMicro())
			slog.Info("validator: proof ready for own solver 鈥?local delivery",
				"orderId", shortID(item.orderID))
			if ve.onSettlementProofReady != nil {
				ve.onSettlementProofReady(item.orderID, proofHex)
			}
		} else if item.endpoint != "" {
			ve.pushSettlementProofToSolver(item.orderID, item.solver, item.endpoint, proofHex)
		}
	}
}

// pushSettlementProofToSolver sends the settlement proof to the solver via HTTP.
func (ve *ValidatorEngine) pushSettlementProofToSolver(orderID, solver, endpoint, proofHex string) {
	proof := SettlementProof{
		OrderID:    orderID,
		Solver:     solver,
		FillTxHash: "",
		Signature:  proofHex,
	}
	body, _ := json.Marshal(proof)
	url := fmt.Sprintf("%s/v1/settlement-proof", endpoint)
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		slog.Warn("validator: push settlement proof to solver failed", "solver", solver[:10]+"...", "err", err)
		return
	}
	resp.Body.Close()
	slog.Info("validator: settlement proof pushed to solver", "solver", solver[:10]+"...", "status", resp.Status)
}

// ========== Fast Path: Winner Confirmation (DEPRECATED / NOT STARTED) ==========
//
// 全部函数自 2026-10-25 起不再从 Start() 启动，保留仅为历史对照与审计。
//
// 背景：这条路径依赖 OrderBook 的 ClaimFinalized 事件，而该事件在当前合约代中
// 已不存在（合并结算改造后只剩 assignSolver）。因此
//   · pollClaimFinalizedEvents() 取 ABI().Events["ClaimFinalized"] 得到零哈希，
//     按零 topic 过滤永远返回空 —— 静默失效；
//   · winnerConfirmed 因此永远为 false，refund 的"快速防线"实际不存在。
// 修复方式：OrderBook.assignSolver 内部直接写 winnerConfirmed，本路径被取代。
//
// 不要把它接回 Start()：除非先在 OrderBook 里重新引入 ClaimFinalized 事件。

func (ve *ValidatorEngine) listenSourceClaimFinalized() {
	defer ve.wg.Done()

	heads, stop := headEvents(ve.ctx, ve.sourceClient, 2*time.Second)
	defer stop()

	for {
		select {
		case <-ve.ctx.Done():
			return
		case _, ok := <-heads:
			if !ok {
				return
			}
			ve.pollClaimFinalizedEvents()
		}
	}
}

func (ve *ValidatorEngine) pollClaimFinalizedEvents() {
	lastBlock := ve.store.GetLastBlock(ve.cfg.SourceChain.ChainID)
	header, err := ve.sourceClient.HeaderByNumber(ve.ctx, nil)
	if err != nil {
		return
	}
	currentBlock := header.Number.Uint64()

	eventSig := ve.orderBookInfo.ABI().Events["ClaimFinalized"].ID
	fromBlock := lastBlock
	if fromBlock == 0 {
		fromBlock = currentBlock
	}
	if fromBlock >= currentBlock {
		return
	}

	query := ethereum.FilterQuery{
		FromBlock: new(big.Int).SetUint64(fromBlock + 1),
		ToBlock:   new(big.Int).SetUint64(currentBlock),
		Addresses: []common.Address{ve.orderBookInfo.Address()},
		Topics:    [][]common.Hash{{eventSig}},
	}

	logs, err := ve.sourceClient.FilterLogs(ve.ctx, query)
	if err != nil {
		return
	}

	for _, l := range logs {
		ev, err := ParseClaimFinalized(ve.orderBookInfo.ABI(), l)
		if err != nil {
			continue
		}

		slog.Info("validator: ClaimFinalized observed 鈥?signing fast path",
			"orderId", shortID(ev.OrderID),
			"winner", ev.Winner[:10]+"...",
		)

		// Sign winner confirmation — an Assignment structType statement (P0-2).
		// 2026-10-27: this used to reuse the settlement preimage with chainId in the
		// fillTxHash slot; it is now the dedicated EIP-712 Assignment digest, and the
		// winner abstains from confirming itself.
		if strings.EqualFold(ev.Winner, ve.fromAddr.Hex()) {
			slog.Debug("validator: abstain from confirming own selection",
				"orderId", shortID(ev.OrderID), "self", ve.fromAddr.Hex()[:10])
			continue
		}
		sigHex, err := ve.cfg.SignAssignmentHex(
			ve.privateKey, ev.OrderID, ev.Winner, ve.cfg.SourceChain.ChainID,
		)
		if err != nil {
			slog.Error("validator: sign winner confirmation", "orderId", shortID(ev.OrderID), "error", err)
			continue
		}

		// Store locally
		ve.fastPathMu.Lock()
		if ve.fastPathSigs[ev.OrderID] == nil {
			ve.fastPathSigs[ev.OrderID] = make(map[string]string)
		}
		ve.fastPathSigs[ev.OrderID][ve.fromAddr.Hex()] = sigHex
		count := len(ve.fastPathSigs[ev.OrderID])
		ve.fastPathMu.Unlock()

		slog.Info("validator: fast path signed", "orderId", shortID(ev.OrderID), "signatures", count)

		// Gossip to peers
		if ve.broadcastFastPathSigFn != nil {
			ve.broadcastFastPathSigFn(ev.OrderID, ev.Winner, sigHex)
		}
	}
}

func (ve *ValidatorEngine) fastPathLoop() {
	defer ve.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ve.ctx.Done():
			return
		case <-ticker.C:
			ve.trySubmitConfirmWinner()
		}
	}
}

func (ve *ValidatorEngine) trySubmitConfirmWinner() {
	ve.fastPathMu.Lock()
	var ready []struct {
		orderID string
		sigs    map[string]string
	}
	for orderID, sigs := range ve.fastPathSigs {
		if uint64(len(sigs)) >= ve.cfg.Threshold {
			ready = append(ready, struct {
				orderID string
				sigs    map[string]string
			}{orderID, sigs})
		}
	}
	ve.fastPathMu.Unlock()

	for _, item := range ready {
		orderIDHash := common.HexToHash(item.orderID)

		// Check if already confirmed
		confirmData, err := ve.orderBookInfo.ABI().Pack("winnerConfirmed", orderIDHash)
		if err != nil {
			continue
		}
		confirmResult, err := ve.sourceClient.CallContract(ve.ctx, ethereum.CallMsg{
			To:   &ve.orderBookInfo.address,
			Data: confirmData,
		}, nil)
		if err == nil {
			var confirmed bool
			if err := ve.orderBookInfo.ABI().UnpackIntoInterface(&confirmed, "winnerConfirmed", confirmResult); err == nil && confirmed {
				ve.fastPathMu.Lock()
				delete(ve.fastPathSigs, item.orderID)
				ve.fastPathMu.Unlock()
				continue
			}
		}

		// Build proof and submit
		proofHex, err := BuildSettlementProofHex(item.sigs)
		if err != nil {
			slog.Warn("validator: build winner confirmation proof", "orderId", shortID(item.orderID), "error", err)
			continue
		}

		// 2026-11-23 stateless: no on-chain election record exists, so this legacy
		// fast path has nothing to read and is skipped in committee mode.
		if ve.committee != nil {
			continue
		}
		stored, err := ve.store.GetOrder(item.orderID)
		if err != nil || stored == nil || stored.Solver == "" {
			continue
		}
		ve.submitConfirmWinner(item.orderID, common.HexToAddress(stored.Solver), proofHex)
	}
}

func (ve *ValidatorEngine) submitConfirmWinner(orderID string, winner common.Address, proofHex string) {
	orderIDHash := common.HexToHash(orderID)
	proofBytes, err := hex.DecodeString(strings.TrimPrefix(proofHex, "0x"))
	if err != nil {
		slog.Error("validator: decode winner proof", "orderId", shortID(orderID), "error", err)
		return
	}

	packed, err := ve.orderBookInfo.ABI().Pack("confirmWinner", orderIDHash, winner, proofBytes)
	if err != nil {
		slog.Error("validator: pack confirmWinner", "orderId", shortID(orderID), "error", err)
		return
	}

	chainID := big.NewInt(int64(ve.cfg.SourceChain.ChainID))
	gasPrice, _ := ve.sourceClient.SuggestGasPrice(ve.ctx)
	if gasPrice == nil {
		gasPrice = big.NewInt(20_000_000_000)
	}

	nonce, err := ve.sourceClient.PendingNonceAt(ve.ctx, ve.fromAddr)
	if err != nil {
		slog.Warn("validator: get nonce for confirmWinner", "error", err)
		return
	}

	tx := types.NewTransaction(nonce, ve.orderBookInfo.address, big.NewInt(0),
		300_000, gasPrice, packed)

	signedTx, err := types.SignTx(tx, types.NewEIP155Signer(chainID), ve.privateKey)
	if err != nil {
		slog.Error("validator: sign confirmWinner tx", "orderId", shortID(orderID), "error", err)
		return
	}

	err = ve.sourceClient.SendTransaction(ve.ctx, signedTx)
	if err != nil {
		slog.Warn("validator: send confirmWinner tx", "orderId", shortID(orderID), "error", err)
		return
	}

	slog.Info("validator: confirmWinner submitted",
		"orderId", shortID(orderID),
		"winner", winner.Hex()[:10]+"...",
		"tx", signedTx.Hash().Hex()[:20]+"...",
		"numSigs", len(proofBytes)/65,
	)

	ve.fastPathMu.Lock()
	delete(ve.fastPathSigs, orderID)
	ve.fastPathMu.Unlock()
}

// =============================================================================
// Solver Selection: Claim-Based (solvers opt-in, validators pick best)
// =============================================================================
//
// Flow:
//  1. OrderLocked detected 鈫?claim window opened (NotifyLock)
//  2. Each solver independently assesses risk
//  3. Solver that passes assessment 鈫?signs OrderClaim 鈫?gossips to peers
//  4. Validators collect claims during the claim window
//  5. When window closes (or enough claims), validators select the best solver
//  6. Validators sign the selection 鈫?gossip 鈫?submit assignSolver on-chain
//  7. Non-selected solvers participate as validators for settlement proofs
//
// Risk-averse solvers (high confirmation requirements) naturally claim later,
// giving early-claiming risk-tolerant solvers an advantage.

// claimCollectionLoop periodically checks if the claim window has expired for
// any order, then selects the winner from collected claims.
func (ve *ValidatorEngine) claimCollectionLoop() {
	defer ve.wg.Done()
	// 100 ms（原 1 s）：这是 T_exec 关键路径上的窗口到期检查
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ve.ctx.Done():
			return
		case <-ticker.C:
			ve.processClosedClaimWindows()
		}
	}
}

func (ve *ValidatorEngine) processClosedClaimWindows() {
	// 2026-10-24 (M2): 选主不再依赖 claim 集合 —— 候选来自链上注册表
	// （交易域 + 可服务额度过滤、折让竞价、每单哈希轮转），全部是链上状态，
	// 因此**窗口没有任何存在理由**：锁定事件一到，下一个 100 ms tick 就选主。
	// 效果：T_coord 从 1.5~2.5 s 降到 ~0.1 s，且不再有"窗口长度"这个调参依赖。
	ve.claimsMu.Lock()
	var ready []string
	for orderID := range ve.claimWindowOpen {
		ready = append(ready, orderID)
	}
	ve.claimsMu.Unlock()

	for _, orderID := range ready {
		ve.selectWinnerFromClaims(orderID)
	}
}

// selectWinnerFromClaims picks the best solver from those who submitted claims.
// Only solvers who actively opted-in (passed their own risk assessment) are considered.
// Selection order: fee discount DESC 鈫?stake DESC 鈫?reputation DESC 鈫?address ASC.
func (ve *ValidatorEngine) selectWinnerFromClaims(orderID string) {
	ve.claimsMu.Lock()
	claims := ve.pendingClaims[orderID]
	delete(ve.pendingClaims, orderID)
	delete(ve.claimWindowOpen, orderID)
	delete(ve.claimLastAt, orderID)
	ve.claimsMu.Unlock()

	// 2026-11-23 stateless: the election input is the indexed lock, not getOrder().
	lock, err := ve.store.GetLock(orderID)
	if err != nil || lock == nil {
		slog.Warn("validator: cannot read indexed lock for selection", "orderId", shortID(orderID), "error", err)
		return
	}
	if existing, e := ve.store.GetOrder(orderID); e == nil && existing != nil && existing.Solver != "" {
		slog.Info("validator: order already assigned, skipping selection", "orderId", shortID(orderID))
		return
	}

	// ===== 2026-10-24 (M1): 选主 = 链上「交易域 + 可服务额度」过滤 + 折让竞价 + 每单哈希轮转 =====
	// 设计文档要求 solver 登记「可服务额度」与「交易域」，此前选主完全没有用上，
	// 结果可能把订单判给一个不支持该链或额度已耗尽的 solver —— assignSolver 会因
	// consumeCapacity 不足而 revert，订单随即卡死在 fill_timeout（实测现象）。
	// 同时，静态排序（discount→stake→rep→addr）对同一批 solver 是常量，
	// 会让**每个订单都命中同一个地址**，等于把全部流量压给一个 solver：
	// 这正是流动性耗尽攻击的入口。这里改用 H(orderId‖addr‖stake) 作为平局键，
	// 既保持确定性（全部输入来自链上状态），又实现每单轮转、负载分散。
	//
	// 一次 RPC 取回全部数据（逐个 solver 调用会产生 2N 次串行 RPC，实测拖慢约 1 s）。
	lockAmount, e := parseBigDecimal("amount", lock.Amount)
	if e != nil {
		slog.Warn("validator: indexed lock has no usable amount", "orderId", shortID(orderID), "error", e)
		return
	}
	addrs, stakes, reps, discounts, caps, supp, rerr :=
		ve.solverRegistry.GetAllActiveSolversForChain(new(big.Int).SetUint64(lock.DestinationChain))
	if rerr != nil || len(addrs) == 0 {
		slog.Warn("validator: cannot enumerate active solvers for selection",
			"orderId", shortID(orderID), "error", rerr)
		return
	}

	type cand struct {
		addr     common.Address
		endpoint string
		discount int64
		weight   *big.Int
	}
	oid := common.HexToHash(orderID)
	var cands []cand
	skipChain, skipCap, skipStake := 0, 0, 0
	for i, a := range addrs {
		// ① 交易域：必须声明支持目标链
		if i < len(supp) && !supp[i] {
			skipChain++
			continue
		}
		// ② 可服务额度：容量必须覆盖本单金额（抗流动性耗尽）
		if i < len(caps) && caps[i] != nil && caps[i].Cmp(lockAmount) < 0 {
			skipCap++
			continue
		}
		// ③ 质押 / 信誉门槛
		stake := big.NewInt(0)
		if i < len(stakes) && stakes[i] != nil {
			stake = stakes[i]
		}
		rep := big.NewInt(0)
		if i < len(reps) && reps[i] != nil {
			rep = reps[i]
		}
		if ve.cfg.SolverSelection.MinStakeForSelection > 0 &&
			stake.Uint64() < ve.cfg.SolverSelection.MinStakeForSelection {
			skipStake++
			continue
		}
		if ve.cfg.SolverSelection.MinReputation > 0 &&
			rep.Uint64() < ve.cfg.SolverSelection.MinReputation {
			skipStake++
			continue
		}
		disc := int64(0)
		if i < len(discounts) && discounts[i] != nil {
			disc = discounts[i].Int64()
		}
		raw := make([]byte, 0, 96)
		raw = append(raw, oid.Bytes()...)
		raw = append(raw, a.Bytes()...)
		raw = append(raw, common.BigToHash(stake).Bytes()...)
		cands = append(cands, cand{
			addr: a, discount: disc,
			weight: new(big.Int).SetBytes(crypto.Keccak256(raw)),
		})
	}
	if len(cands) == 0 {
		slog.Warn("validator: no eligible solver after capacity/domain filtering",
			"orderId", shortID(orderID), "total", len(addrs),
			"skipNoChain", skipChain, "skipNoCapacity", skipCap, "skipStakeRep", skipStake,
			"amount", lock.Amount)
		return
	}

	// 排序：折让 DESC（竞价）→ H(orderId‖addr‖stake) ASC（每单轮转）
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].discount != cands[j].discount {
			return cands[i].discount > cands[j].discount
		}
		if c := cands[i].weight.Cmp(cands[j].weight); c != 0 {
			return c < 0
		}
		return cands[i].addr.Hex() < cands[j].addr.Hex()
	})
	winner := cands[0]

	// endpoint：链上登记值为准（claim 仅作后备）
	if ep, e := ve.solverRegistry.GetSolverEndpoint(winner.addr); e == nil && ep != "" {
		winner.endpoint = ep
	}
	if winner.endpoint == "" && claims != nil {
		for _, c := range claims {
			if strings.EqualFold(c.Solver, winner.addr.Hex()) && c.Endpoint != "" {
				winner.endpoint = c.Endpoint
				break
			}
		}
	}

	slog.Info("validator: winner selected (capacity+domain filtered, per-order hash)",
		"orderId", shortID(orderID),
		"winner", winner.addr.Hex()[:10]+"...",
		"discountBps", winner.discount,
		"candidates", len(cands),
		"claimants", len(claims),
		"amount", lock.Amount)

	ve.signAndGossipSelection(orderID, winner.addr.Hex(), winner.endpoint)
}

// signAndGossipSelection signs the selected winner and gossips to peers.
// Reuses the same SolverAssignment gossip protocol as the old deterministic selection.
func (ve *ValidatorEngine) signAndGossipSelection(orderID, solver, endpoint string) {
	if ve.cfg.Committee != nil {
		ve.signV2Assignment(orderID, solver, endpoint)
		return
	}
	digest, err := ve.cfg.AssignmentDigest(orderID, solver, ve.cfg.SourceChain.ChainID)
	if err != nil {
		return
	}
	if err := ve.store.ReserveDecision(ve.cfg.Contracts.Verifier+":legacy:assignment:"+orderID, digest.Hex()); err != nil {
		slog.Error("assignment signing journal", "error", err)
		return
	}
	// 2026-10-25: 与结算签名一致，只有治理白名单验证者才签选主证书。
	if !ve.isSelfValidator() {
		slog.Debug("validator: skip selection signing, not a governance-approved validator",
			"orderId", shortID(orderID), "self", ve.fromAddr.Hex()[:10])
		return
	}
	// 2026-10-27 (P0-2): 被选中的 solver 不为自己的当选投票（链上同一弃权约束）。
	if strings.EqualFold(solver, ve.fromAddr.Hex()) {
		slog.Debug("validator: abstain from signing own selection",
			"orderId", shortID(orderID), "self", ve.fromAddr.Hex()[:10])
		return
	}
	// 选主语句是 EIP-712 的独立 structType（Assignment），与结算证书不可互换（P0-2）
	sigHex, err := ve.cfg.SignAssignmentHex(ve.privateKey, orderID, solver, ve.cfg.SourceChain.ChainID)
	if err != nil {
		slog.Error("validator: sign selection", "orderId", shortID(orderID), "error", err)
		return
	}

	ve.selectionMu.Lock()
	if ve.selectionSigs[orderID] == nil {
		ve.selectionSigs[orderID] = make(map[string]*assignmentState)
	}
	key := strings.ToLower(solver)
	st := ve.selectionSigs[orderID][key]
	if st == nil {
		st = &assignmentState{solver: solver, endpoint: endpoint, sigs: make(map[string]string)}
		ve.selectionSigs[orderID][key] = st
	}
	st.sigs[strings.ToLower(ve.fromAddr.Hex())] = sigHex
	count := len(st.sigs)
	ve.selectionMu.Unlock()

	slog.Info("validator: selection signed",
		"orderId", shortID(orderID), "sigs", count, "need", ve.cfg.Threshold)

	// Gossip to peers (reuses /v1/assignment/signature endpoint)
	assignment := SolverAssignment{
		OrderID: orderID, Solver: solver, Endpoint: endpoint,
		ChainID: ve.cfg.SourceChain.ChainID,
		Signer:  ve.fromAddr.Hex(), Signature: sigHex,
	}
	body, _ := json.Marshal(assignment)
	for _, peer := range ve.cfg.Peers {
		go func(p PeerNode) {
			http.Post(fmt.Sprintf("%s/v1/assignment/signature", p.URL),
				"application/json", bytes.NewReader(body))
		}(peer)
	}
}

// selectionSubmitLoop periodically submits assignSolver when threshold
// signatures on the winner selection are collected.
func (ve *ValidatorEngine) selectionSubmitLoop() {
	defer ve.wg.Done()
	// 100 ms（原 2 s）：这是 T_exec 关键路径上"集齐门限签名 → 提交 assignSolver"的那一段
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ve.ctx.Done():
			return
		case <-ticker.C:
			ve.trySubmitSelection()
		}
	}
}

func (ve *ValidatorEngine) trySubmitSelection() {
	if ve.committee != nil {
		return
	}
	type item struct {
		orderID, solver, endpoint string
		sigs                      map[string]string
	}
	var ready []item

	ve.selectionMu.Lock()
	for orderID, bySolver := range ve.selectionSigs {
		for key, st := range bySolver {
			if uint64(len(st.sigs)) >= ve.cfg.Threshold {
				ready = append(ready, item{orderID, st.solver, st.endpoint, st.sigs})
				delete(bySolver, key)
				break // 一个订单只需提交一个达到门限的赢家
			}
		}
		if len(bySolver) == 0 {
			delete(ve.selectionSigs, orderID)
		}
	}
	ve.selectionMu.Unlock()

	for _, item := range ready {
		if ve.committee != nil {
			// Stateless V2 records no assignment on chain: the assignment certificate
			// is delivered over the committee share channel instead (committeeLoop).
			continue
		}
		if existing, e := ve.store.GetOrder(item.orderID); e == nil && existing != nil && existing.Solver != "" {
			continue
		}

		proofHex, err := BuildSettlementProofHex(item.sigs)
		if err != nil {
			slog.Warn("validator: build selection proof", "orderId", shortID(item.orderID), "error", err)
			continue
		}
		ve.submitAssignSolver(item.orderID, item.solver, item.endpoint, proofHex)
	}
}

func (ve *ValidatorEngine) submitAssignSolver(orderID, solver, endpoint, proofHex string) {
	orderIDHash := common.HexToHash(orderID)
	solverAddr := common.HexToAddress(solver)
	proofBytes, err := hex.DecodeString(strings.TrimPrefix(proofHex, "0x"))
	if err != nil {
		return
	}

	chainID := big.NewInt(int64(ve.cfg.SourceChain.ChainID))
	gasPrice, _ := ve.sourceClient.SuggestGasPrice(ve.ctx)
	if gasPrice == nil {
		gasPrice = big.NewInt(20_000_000_000)
	}
	nonce, err := ve.sourceClient.PendingNonceAt(ve.ctx, ve.fromAddr)
	if err != nil {
		return
	}

	packed, _ := ve.orderBookInfo.ABI().Pack("assignSolver", orderIDHash, solverAddr, endpoint, proofBytes)
	gasLimit := uint64(300_000)
	if ve.committee != nil {
		to := ve.orderBookInfo.Address()
		estimated, e := ve.sourceClient.EstimateGas(ve.ctx, ethereum.CallMsg{From: ve.fromAddr, To: &to, Data: packed})
		if e != nil {
			slog.Warn("assignment estimate", "error", e)
			return
		}
		gasLimit = estimated + estimated/5
	}
	tx := types.NewTransaction(nonce, ve.orderBookInfo.Address(), big.NewInt(0), gasLimit, gasPrice, packed)
	signedTx, err := types.SignTx(tx, types.NewEIP155Signer(chainID), ve.privateKey)
	if err != nil {
		return
	}

	if err := ve.sourceClient.SendTransaction(ve.ctx, signedTx); err != nil {
		slog.Warn("validator: send assignSolver", "orderId", shortID(orderID), "error", err)
		return
	}

	slog.Info("validator: assignSolver submitted",
		"orderId", shortID(orderID),
		"solver", solver[:10]+"...",
		"tx", signedTx.Hash().Hex()[:20]+"...",
	)

	// Notify our own solver engine if we are the selected solver
	if ve.onSolverAssigned != nil && strings.EqualFold(solver, ve.fromAddr.Hex()) {
		ve.onSolverAssigned(orderID)
	}

	// 2026-10-24 (A): 若赢家不是本节点，直接把指派推给它的 endpoint。
	// 否则赢家只能等链上 assignSolver 落块 + 自己的轮询，白多一个出块周期
	// （真实部署里 solver 通常不是验证者，这条路径是常态而不是例外）。
	if !strings.EqualFold(solver, ve.fromAddr.Hex()) && endpoint != "" {
		body := []byte(fmt.Sprintf(`{"orderId":%q}`, orderID))
		go func(ep string) {
			url := fmt.Sprintf("%s/v1/assignment/assigned", ep)
			resp, perr := p2pClient.Post(url, "application/json", bytes.NewReader(body))
			if perr != nil {
				slog.Debug("validator: assignment push failed", "orderId", shortID(orderID), "url", url, "error", perr)
				return
			}
			resp.Body.Close()
			slog.Debug("validator: assignment pushed to solver", "orderId", shortID(orderID), "status", resp.StatusCode)
		}(endpoint)
	}
}

// =============================================================================
// OrderClaim: Receive & Store
// =============================================================================

// StoreOrderClaim stores a claim received from a solver (via P2P gossip).
// Returns the number of claims collected so far for this order.
func (ve *ValidatorEngine) StoreOrderClaim(orderID string, claim *OrderClaim) int {
	ve.claimsMu.Lock()
	defer ve.claimsMu.Unlock()
	if ve.pendingClaims[orderID] == nil {
		ve.pendingClaims[orderID] = make(map[string]*OrderClaim)
	}
	ve.pendingClaims[orderID][strings.ToLower(claim.Solver)] = claim
	// 记录到达时刻：窗口改为"claim 静默 quietMs 后关闭"
	ve.claimLastAt[orderID] = time.Now().UnixMilli()
	return len(ve.pendingClaims[orderID])
}

// StoreAssignmentSig stores a received peer selection signature. Used by P2P handler.
func (ve *ValidatorEngine) StoreAssignmentSig(orderID, signer, sigHex, solver, endpoint string) int {
	ve.selectionMu.Lock()
	defer ve.selectionMu.Unlock()
	// 2026-10-14 bugfix: 按**赢家**分别计票。
	// 旧实现每个 orderId 只保留一个 assignmentState.solver，却把任何签名者的签名都塞进去：
	// 若该签名者签的是另一个赢家，签名内容与提交时的 solver 不匹配，链上门限校验必然失败，
	// assignSolver 因而永不落链（实测 3/5 订单卡在 "verifyOrder not ready"，证书本身却是齐的）。
	if ve.selectionSigs[orderID] == nil {
		ve.selectionSigs[orderID] = make(map[string]*assignmentState)
	}
	key := strings.ToLower(solver)
	st := ve.selectionSigs[orderID][key]
	if st == nil {
		st = &assignmentState{solver: solver, endpoint: endpoint, sigs: make(map[string]string)}
		ve.selectionSigs[orderID][key] = st
	}
	st.sigs[strings.ToLower(signer)] = sigHex
	return len(st.sigs)
}

// =============================================================================
// Reputation: consensus participation scoring
// =============================================================================
