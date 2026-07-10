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
	"github.com/ethereum/go-ethereum/ethclient"
)

// ValidatorEngine manages event observation, lock-fill matching, fast-path winner
// confirmation, and gossip+threshold-sig for settlement certification.
//
// The key architectural change from the old validator_service is:
// proofs are NOT pushed via HTTP to solvers. Instead, the OnBlockDecided callback
// checks if a settled cert belongs to the local solver and extracts the proof locally.
type ValidatorEngine struct {
	cfg DualPathNodeConfig
	store *Store

	// Chain clients (shared with SolverEngine)
	sourceClient  *ethclient.Client
	targetClients map[uint64]*ethclient.Client

	// Contract ABIs (for event parsing)
	orderBookInfo   *OrderBookContract
	solverRegistry  *SolverRegistryContract
	fillVaultInfos   map[uint64]*FillVaultContract

	// Identity
	privateKey *ecdsa.PrivateKey
	fromAddr   common.Address

	// Validator set: address (lowercase hex) → validator index
	validatorSet map[string]uint64

	// Pending unmatched events
	pendingLockIDs    map[string]bool
	pendingFillIDs    map[string]bool

	// Claim-based solver selection: solvers opt-in after risk assessment,
	// validators collect claims, then select the best from among claimants.
	pendingClaims   map[string]map[string]*OrderClaim // orderId → solverAddr → claim
	claimWindowOpen map[string]int64                   // orderId → windowStartUnixMs
	claimsMu        sync.Mutex

	// Winner selection: validators sign the selected winner (reuses SolverAssignment gossip)
	selectionSigs map[string]*assignmentState // orderId → assignmentState
	selectionMu   sync.Mutex

	// Fast path: winner confirmation signatures
	fastPathSigs map[string]map[string]string // orderId → signerAddr → sigHex
	fastPathMu   sync.Mutex

	// Settlement proof: gossip + threshold signatures (replaces HotStuff BFT)
	settlementSigs map[string]*settlementSigState // orderId → state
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

	mu     sync.Mutex
	ctx    context.Context
	wg     sync.WaitGroup
}

func NewValidatorEngine(
	cfg DualPathNodeConfig,
	store *Store,
	sourceClient *ethclient.Client,
	targetClients map[uint64]*ethclient.Client,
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
		cfg:             cfg,
		store:           store,
		sourceClient:    sourceClient,
		targetClients:   targetClients,
		orderBookInfo:   orderBook,
		solverRegistry:  solverRegistry,
		fillVaultInfos:   fillVaults,
		privateKey:      privateKey,
		fromAddr:        fromAddr,
		validatorSet:    validatorSet,
		pendingLockIDs:    make(map[string]bool),
		pendingFillIDs:    make(map[string]bool),
		pendingClaims:    make(map[string]map[string]*OrderClaim),
		claimWindowOpen:  make(map[string]int64),
		selectionSigs:    make(map[string]*assignmentState),
		fastPathSigs:    make(map[string]map[string]string),

		settlementSigs: make(map[string]*settlementSigState),
		ctx:             ctx,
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
// is detected. Opens the claim window — solvers who pass risk assessment will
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

	// Target chain event listeners (source chain events are fed by shared indexer via NotifyLock)
	for chainID := range ve.targetClients {
		ve.wg.Add(1)
		go ve.listenTargetEvents(chainID)
	}

	// Matching engine
	ve.wg.Add(1)
	go ve.matchLoop()

	// Fast path: ClaimFinalized events
	ve.wg.Add(1)
	go ve.listenSourceClaimFinalized()

	// Fast path: periodic confirmWinner submission
	ve.wg.Add(1)
	go ve.fastPathLoop()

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

func (ve *ValidatorEngine) listenTargetEvents(chainID uint64) {
	defer ve.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	client := ve.targetClients[chainID]
	fp := ve.fillVaultInfos[chainID]

	for {
		select {
		case <-ve.ctx.Done():
			return
		case <-ticker.C:
			ve.pollTargetEvents(chainID, client, fp)
		}
	}
}

func (ve *ValidatorEngine) pollTargetEvents(chainID uint64, client *ethclient.Client, fp *FillVaultContract) {
	lastBlock := ve.store.GetLastBlock(chainID)
	header, err := client.HeaderByNumber(ve.ctx, nil)
	if err != nil {
		slog.Warn("validator: get target header", "chain", chainID, "error", err)
		return
	}
	currentBlock := header.Number.Uint64()
	if lastBlock == 0 && currentBlock > 50 {
		lastBlock = currentBlock - 50
	}
	if currentBlock <= lastBlock {
		return
	}

	fromBlock := lastBlock + 1
	toBlock := currentBlock

	eventSig := fp.ABI().Events["OrderFilled"].ID
	query := ethereum.FilterQuery{
		FromBlock: new(big.Int).SetUint64(fromBlock),
		ToBlock:   new(big.Int).SetUint64(toBlock),
		Addresses: []common.Address{fp.address},
		Topics:    [][]common.Hash{{eventSig}},
	}

	logs, err := client.FilterLogs(ve.ctx, query)
	if err != nil {
		slog.Warn("validator: filter target logs", "chain", chainID, "error", err)
		return
	}

	for _, l := range logs {
		eventKey := fmt.Sprintf("tgt:%d:%s:%d", chainID, l.TxHash.Hex(), l.Index)
		if ve.store.IsEventProcessed(eventKey) {
			continue
		}
		ev, err := ParseOrderFilled(fp.ABI(), l)
		if err != nil {
			slog.Warn("validator: parse OrderFilled", "error", err)
			continue
		}

		fill := &StoredFill{
			OrderID:       ev.OrderID,
			Solver:        ev.Solver,
			Token:         ev.Token,
			Amount:        ev.Amount.String(),
			Recipient:     ev.Recipient,
			SourceChainID: ev.SourceChainID,
			FillTxHash:    ev.FillTxHash,
			FillBlock:     ev.BlockNum,
			FillTx:        ev.TxHash,
			CreatedAt:     time.Now().Unix(),
		}
		ve.store.UpsertFill(fill)
		ve.store.MarkEventProcessed(eventKey, ev.OrderID)

		ve.mu.Lock()
		ve.pendingFillIDs[ev.OrderID] = true
		ve.mu.Unlock()

		slog.Info("[OVERHEAD] fill_detected", "orderId", shortID(ev.OrderID), "ts", time.Now().UnixMicro())
					slog.Info("validator: fill event", "orderId", shortID(ev.OrderID), "chain", chainID,
			"solver", ev.Solver[:10]+"...")
	}

	if toBlock > fromBlock || len(logs) > 0 {
		ve.store.SetLastBlock(chainID, toBlock)
	}
}

// ========== Match Loop ==========

func (ve *ValidatorEngine) matchLoop() {
	defer ve.wg.Done()
	ticker := time.NewTicker(3 * time.Second)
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
			ve.mu.Lock()
			delete(ve.pendingLockIDs, orderID)
			delete(ve.pendingFillIDs, orderID)
			ve.mu.Unlock()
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
			Recipient:  fill.Recipient,
			Endpoint:   endpoint,
		}

		ve.store.MarkLockVerified(orderID)
		ve.store.MarkFillVerified(orderID)

		ve.mu.Lock()
		delete(ve.pendingLockIDs, orderID)
		delete(ve.pendingFillIDs, orderID)
		ve.mu.Unlock()

		// Immediately sign and gossip — no HotStuff leader/proposal/vote cycle.
		// Settlement proofs use the same gossip+threshold pattern as solver assignment.
		ve.signAndGossipSettlement(cert.OrderID, cert.Solver, cert.FillTxHash, cert.Endpoint)
	}
}

// verifyMatch checks that lock and fill amounts match, and that recipient + target chain are consistent.
func (ve *ValidatorEngine) verifyMatch(lock *StoredLock, fill *StoredFill) bool {
	if lock.Amount != fill.Amount {
		slog.Warn("validator: amount mismatch", "lockAmt", lock.Amount, "fillAmt", fill.Amount)
		return false
	}
	// Recipient check
	if lock.Recipient != "" && fill.Recipient != "" {
		lockRecipient := strings.ToLower(lock.Recipient)
		fillRecipient := strings.ToLower(fill.Recipient)
		if len(fillRecipient) >= 42 {
			fillSuffix := fillRecipient[len(fillRecipient)-40:]
			lockSuffix := lockRecipient[len(lockRecipient)-40:]
			if fillSuffix != lockSuffix {
				slog.Warn("validator: recipient mismatch",
					"lockRecipient", lockRecipient[:20]+"...",
					"fillRecipient", fillRecipient[:20]+"...")
				return false
			}
		}
	}
	// Cross-chain: lock.TargetChain = destination, fill.SourceChainID = origin. They differ by design.
	// Verify only that the fill's source chain matches our configured source chain.
	if fill.SourceChainID != 0 && fill.SourceChainID != ve.cfg.SourceChain.ChainID {
		slog.Warn("validator: fill source chain mismatch",
			"fillSourceChain", fill.SourceChainID,
			"expectedSrcChain", ve.cfg.SourceChain.ChainID)
		return false
	}
	return true
}

// ========== Settlement Proof: Gossip + Threshold Signatures ==========
// Replaces the HotStuff BFT consensus layer. Validators independently verify
// each lock+fill match, sign the settlement message, and gossip signatures.
// When threshold signatures are collected, the proof is pushed to the solver.

// signAndGossipSettlement signs the settlement message for a matched lock-fill pair
// and gossips the signature to all peer validators.
func (ve *ValidatorEngine) signAndGossipSettlement(orderID, solver, fillTxHash, endpoint string) {
	sigHex, err := SignSettlementMessageHex(ve.privateKey, orderID, solver, fillTxHash)
	if err != nil {
		slog.Error("validator: sign settlement", "orderId", shortID(orderID), "error", err)
		return
	}

	// Store locally (counts toward threshold)
	count := ve.StoreSettlementSig(orderID, solver, fillTxHash, endpoint,
		strings.ToLower(ve.fromAddr.Hex()), sigHex)

	slog.Info("[OVERHEAD] sign_complete", "orderId", shortID(orderID), "ts", time.Now().UnixMicro())
		slog.Info("validator: settlement signed",
		"orderId", shortID(orderID),
		"sigs", count, "need", ve.cfg.Threshold,
	)

	// Gossip to peers
	msg := SettlementSigMessage{
		OrderID:    orderID,
		Solver:     solver,
		FillTxHash: fillTxHash,
		Endpoint:   endpoint,
		Signer:     ve.fromAddr.Hex(),
		Signature:  sigHex,
	}
	body, _ := json.Marshal(msg)
	for _, peer := range ve.cfg.Peers {
		go func(p PeerNode) {
			http.Post(fmt.Sprintf("%s/v1/settlement/signature", p.URL),
				"application/json", bytes.NewReader(body))
		}(peer)
	}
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
	ticker := time.NewTicker(2 * time.Second)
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
	ve.settlementMu.Lock()
	var ready []struct {
		orderID, solver, fillTxHash, endpoint string
		sigs                                 map[string]string
	}
	for orderID, state := range ve.settlementSigs {
		if uint64(len(state.sigs)) >= ve.cfg.Threshold {
			ready = append(ready, struct {
				orderID, solver, fillTxHash, endpoint string
				sigs                                 map[string]string
			}{orderID, state.solver, state.fillTxHash, state.endpoint, state.sigs})
		}
	}
	for _, item := range ready {
		delete(ve.settlementSigs, item.orderID)
	}
	ve.settlementMu.Unlock()

	for _, item := range ready {
		proofHex, err := BuildSettlementProofHex(item.sigs)
		if err != nil {
			slog.Warn("validator: build settlement proof", "orderId", shortID(item.orderID), "error", err)
			continue
		}

		// Deliver proof to solver: local callback or HTTP push
		if strings.EqualFold(item.solver, ve.fromAddr.Hex()) {
			slog.Info("[OVERHEAD] threshold_reached", "orderId", shortID(item.orderID), "sigs", len(item.sigs), "ts", time.Now().UnixMicro())
			slog.Info("validator: proof ready for own solver — local delivery",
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

// ========== Fast Path: Winner Confirmation ==========

func (ve *ValidatorEngine) listenSourceClaimFinalized() {
	defer ve.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ve.ctx.Done():
			return
		case <-ticker.C:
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

		slog.Info("validator: ClaimFinalized observed — signing fast path",
			"orderId", shortID(ev.OrderID),
			"winner", ev.Winner[:10]+"...",
		)

		// Sign winner confirmation
		sigHex, err := SignSettlementMessageHex(
			ve.privateKey, ev.OrderID, ev.Winner,
			fmt.Sprintf("0x%064x", ve.cfg.SourceChain.ChainID),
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

		// Read winner from chain
		orderInfo, err := ve.orderBookInfo.GetOrder(orderIDHash)
		if err != nil {
			continue
		}
		winner := orderInfo.Solver

		ve.submitConfirmWinner(item.orderID, winner, proofHex)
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
//  1. OrderLocked detected → claim window opened (NotifyLock)
//  2. Each solver independently assesses risk
//  3. Solver that passes assessment → signs OrderClaim → gossips to peers
//  4. Validators collect claims during the claim window
//  5. When window closes (or enough claims), validators select the best solver
//  6. Validators sign the selection → gossip → submit assignSolver on-chain
//  7. Non-selected solvers participate as validators for settlement proofs
//
// Risk-averse solvers (high confirmation requirements) naturally claim later,
// giving early-claiming risk-tolerant solvers an advantage.

// claimCollectionLoop periodically checks if the claim window has expired for
// any order, then selects the winner from collected claims.
func (ve *ValidatorEngine) claimCollectionLoop() {
	defer ve.wg.Done()
	ticker := time.NewTicker(1 * time.Second)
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
	minWaitMs := ve.cfg.SolverSelection.ClaimWindowMs
	if minWaitMs <= 0 {
		minWaitMs = 3000 // default 3s minimum wait after first claim
	}

	now := time.Now().UnixMilli()

	ve.claimsMu.Lock()
	var ready []string
	for orderID, openedAt := range ve.claimWindowOpen {
		claims := ve.pendingClaims[orderID]
		// Only select when: at least 1 claim exists AND minimum wait elapsed
		if len(claims) > 0 && now-openedAt >= minWaitMs {
			ready = append(ready, orderID)
		}
	}
	ve.claimsMu.Unlock()

	for _, orderID := range ready {
		ve.selectWinnerFromClaims(orderID)
	}
}

// selectWinnerFromClaims picks the best solver from those who submitted claims.
// Only solvers who actively opted-in (passed their own risk assessment) are considered.
// Selection order: fee discount DESC → stake DESC → reputation DESC → address ASC.
func (ve *ValidatorEngine) selectWinnerFromClaims(orderID string) {
	ve.claimsMu.Lock()
	claims := ve.pendingClaims[orderID]
	// Only delete entries AFTER confirming we have claims.
	// If we delete and then find no claims, late-arriving claims from
	// risk-averse solvers (who wait 64+ blocks) would be lost.
	if claims == nil || len(claims) == 0 {
		ve.claimsMu.Unlock()
		return
	}
	delete(ve.pendingClaims, orderID)
	delete(ve.claimWindowOpen, orderID)
	ve.claimsMu.Unlock()

	// Check chain state — already assigned?
	orderIDHash := common.HexToHash(orderID)
	oi, err := ve.orderBookInfo.GetOrder(orderIDHash)
	if err != nil || oi.Solver != (common.Address{}) {
		slog.Info("validator: order already assigned, skipping selection",
			"orderId", shortID(orderID))
		return
	}

	type claimCandidate struct {
		addr        string
		feeDiscount int64
		endpoint    string
	}
	var candidates []claimCandidate
	for _, claim := range claims {
		candidates = append(candidates, claimCandidate{
			addr: claim.Solver, feeDiscount: claim.FeeDiscount, endpoint: claim.Endpoint,
		})
	}

	// Enrich with on-chain stake and reputation for sorting.
	// Use GetAllActiveSolvers for a single bulk query, then map back to claimants.
	allSolvers, allStakes, allReps, err := ve.solverRegistry.GetAllActiveSolvers()
	if err != nil {
		slog.Warn("validator: cannot get solver info", "orderId", shortID(orderID), "error", err)
		return
	}
	stakeMap := make(map[string]*big.Int)
	repMap := make(map[string]*big.Int)
	for i, addr := range allSolvers {
		stakeMap[strings.ToLower(addr.Hex())] = allStakes[i]
		repMap[strings.ToLower(addr.Hex())] = allReps[i]
	}

	type enriched struct {
		addr        string
		feeDiscount int64
		endpoint    string
		stake       *big.Int
		reputation  *big.Int
	}
	var eligible []enriched
	for _, c := range candidates {
		addrLower := strings.ToLower(c.addr)
		stake, ok := stakeMap[addrLower]
		if !ok {
			stake = big.NewInt(0)
		}
		rep, ok := repMap[addrLower]
		if !ok {
			rep = big.NewInt(0)
		}
		// Apply config thresholds
		if ve.cfg.SolverSelection.MinStakeForSelection > 0 &&
			stake.Uint64() < ve.cfg.SolverSelection.MinStakeForSelection {
			continue
		}
		if ve.cfg.SolverSelection.MinReputation > 0 &&
			rep.Uint64() < ve.cfg.SolverSelection.MinReputation {
			continue
		}
		eligible = append(eligible, enriched{c.addr, c.feeDiscount, c.endpoint, stake, rep})
	}

	if len(eligible) == 0 {
		slog.Warn("validator: no eligible claimants after filtering",
			"orderId", shortID(orderID), "claimsReceived", len(candidates))
		return
	}

	// Sort: fee discount DESC → stake DESC → reputation DESC → address ASC
	sort.Slice(eligible, func(i, j int) bool {
		ei, ej := eligible[i], eligible[j]
		if ei.feeDiscount != ej.feeDiscount {
			return ei.feeDiscount > ej.feeDiscount // higher discount = better for user
		}
		if cmp := ei.stake.Cmp(ej.stake); cmp != 0 {
			return cmp > 0
		}
		if cmp := ei.reputation.Cmp(ej.reputation); cmp != 0 {
			return cmp > 0
		}
		return strings.ToLower(ei.addr) < strings.ToLower(ej.addr)
	})

	winner := eligible[0]

	slog.Info("validator: winner selected from claims",
		"orderId", shortID(orderID),
		"winner", winner.addr[:10]+"...",
		"feeDiscount", winner.feeDiscount,
		"totalClaimants", len(claims),
		"eligibleCandidates", len(eligible),
	)

	// Sign and gossip the winner selection (reuses assignSolver gossip infrastructure)
	ve.signAndGossipSelection(orderID, winner.addr, winner.endpoint)
}

// signAndGossipSelection signs the selected winner and gossips to peers.
// Reuses the same SolverAssignment gossip protocol as the old deterministic selection.
func (ve *ValidatorEngine) signAndGossipSelection(orderID, solver, endpoint string) {
	chainIDHex := fmt.Sprintf("0x%064x", ve.cfg.SourceChain.ChainID)
	sigHex, err := SignSettlementMessageHex(ve.privateKey, orderID, solver, chainIDHex)
	if err != nil {
		slog.Error("validator: sign selection", "orderId", shortID(orderID), "error", err)
		return
	}

	ve.selectionMu.Lock()
	if ve.selectionSigs[orderID] == nil {
		ve.selectionSigs[orderID] = &assignmentState{
			solver: solver, endpoint: endpoint,
			sigs: make(map[string]string),
		}
	}
	ve.selectionSigs[orderID].sigs[strings.ToLower(ve.fromAddr.Hex())] = sigHex
	count := len(ve.selectionSigs[orderID].sigs)
	ve.selectionMu.Unlock()

	slog.Info("validator: selection signed",
		"orderId", shortID(orderID), "sigs", count, "need", ve.cfg.Threshold)

	// Gossip to peers (reuses /v1/assignment/signature endpoint)
	assignment := SolverAssignment{
		OrderID: orderID, Solver: solver, Endpoint: endpoint,
		ChainID: ve.cfg.SourceChain.ChainID,
		Signer: ve.fromAddr.Hex(), Signature: sigHex,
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
	ticker := time.NewTicker(2 * time.Second)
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
	ve.selectionMu.Lock()
	var ready []struct {
		orderID, solver, endpoint string
		sigs                      map[string]string
	}
	for orderID, state := range ve.selectionSigs {
		if uint64(len(state.sigs)) >= ve.cfg.Threshold {
			ready = append(ready, struct {
				orderID, solver, endpoint string
				sigs                      map[string]string
			}{orderID, state.solver, state.endpoint, state.sigs})
		}
	}
	for _, item := range ready {
		delete(ve.selectionSigs, item.orderID)
	}
	ve.selectionMu.Unlock()

	for _, item := range ready {
		orderIDHash := common.HexToHash(item.orderID)
		oi, err := ve.orderBookInfo.GetOrder(orderIDHash)
		if err != nil || oi.Solver != (common.Address{}) {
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
	tx := types.NewTransaction(nonce, ve.orderBookInfo.Address(), big.NewInt(0), 300_000, gasPrice, packed)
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

	// Notify local solver engine if we're the selected solver
	if ve.onSolverAssigned != nil && strings.EqualFold(solver, ve.fromAddr.Hex()) {
		ve.onSolverAssigned(orderID)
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
	return len(ve.pendingClaims[orderID])
}

// StoreAssignmentSig stores a received peer selection signature. Used by P2P handler.
func (ve *ValidatorEngine) StoreAssignmentSig(orderID, signer, sigHex, solver, endpoint string) int {
	ve.selectionMu.Lock()
	defer ve.selectionMu.Unlock()
	if ve.selectionSigs[orderID] == nil {
		ve.selectionSigs[orderID] = &assignmentState{
			solver: solver, endpoint: endpoint,
			sigs: make(map[string]string),
		}
	}
	ve.selectionSigs[orderID].sigs[strings.ToLower(signer)] = sigHex
	return len(ve.selectionSigs[orderID].sigs)
}

// =============================================================================
// Reputation: consensus participation scoring
// =============================================================================


