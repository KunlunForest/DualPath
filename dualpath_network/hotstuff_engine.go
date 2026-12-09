// HotStuff BFT consensus engine for the validator network.
//
// Implements a chained HotStuff consensus protocol where:
//   1. A rotating leader proposes blocks of settlement certificates.
//   2. Validators vote through 3 phases: Prepare → PreCommit → Commit.
//   3. When 2f+1 Commit votes are collected, a CommitQC is formed and the block is decided.
//   4. Each vote includes per-cert ECDSA signatures for on-chain settlement proofs.
//
// The engine communicates with peers via the OutgoingMsgCh channel and
// receives messages through SubmitProposal / SubmitVote / SubmitSyncQC.
//
// Safety properties:
//   - Quorum intersection: any two QCs for the same height must have 2f+1
//     votes each, so at least f+1 honest validators voted in both → no fork.
//   - Locked QC: a validator only votes for proposals that extend its locked QC.
//
// Reference: "HotStuff: BFT Consensus in the Lens of Blockchain" (Yin et al., 2019)

package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
)

// =============================================================================
// HotStuffEngine
// =============================================================================

// HotStuffEngine implements the HotStuff BFT consensus protocol.
//
// Each validator runs one engine instance. The engine:
//   - Follows the leader schedule to determine proposal order.
//   - Validates proposals, produces votes, and collects QCs.
//   - Produces per-cert ECDSA signatures for on-chain settlement verification.
type HotStuffEngine struct {
	cfg        HotStuffConfig
	privateKey *ecdsa.PrivateKey
	myAddr     string // this validator's EOA address (lowercase hex)

	// Validator set: address (lowercase hex) → validator index
	validatorSet map[string]uint64

	// Consensus state
	mu           sync.Mutex
	currentView  uint64
	currentPhase Phase
	height       uint64

	// Current proposal under consideration
	currentProposal *Proposal

	// QC chain
	highestQC *QuorumCertificate // highest QC we've seen
	prepareQC *QuorumCertificate // QC for the Prepare phase (locks us to this)
	lockedQC  *QuorumCertificate // QC that we are locked on (safety guarantee)

	// Vote storage per proposal
	prepareVotes   map[string]*Vote // validator addr → Vote (Prepare phase)
	preCommitVotes map[string]*Vote // validator addr → Vote (PreCommit phase)
	commitVotes    map[string]*Vote // validator addr → Vote (Commit phase)

	// View change tracking
	viewTimer    *time.Timer
	viewFailures int // consecutive view failures for exponential backoff

	// Leader schedule
	myScheduleIndex int

	// Channels for incoming messages
	proposalCh chan *Proposal
	voteCh     chan *Vote
	syncQCCh   chan *QuorumCertificate

	// Outgoing messages and callback
	OutgoingMsgCh  chan *HotStuffMessage
	OnBlockDecided func(*Proposal, *QuorumCertificate)

	ctx    context.Context
	logger *slog.Logger
}

// NewHotStuffEngine creates a new HotStuff consensus engine.
//
// Parameters:
//   - cfg: consensus parameters (validator count, quorum size, timeouts, etc.)
//   - privateKey: this validator's ECDSA private key for signing votes and certs
//   - myAddr: this validator's EOA address (hex, for identifying self in messages)
//   - validatorSet: map of validator EOA addresses (lowercase hex) to their index
//   - ctx: shutdown context
//   - logger: structured logger
func NewHotStuffEngine(
	cfg HotStuffConfig,
	privateKey *ecdsa.PrivateKey,
	myAddr string,
	validatorSet map[string]uint64,
	ctx context.Context,
	logger *slog.Logger,
) *HotStuffEngine {
	hs := &HotStuffEngine{
		cfg:             cfg,
		privateKey:      privateKey,
		myAddr:          strings.ToLower(myAddr),
		validatorSet:    validatorSet,
		currentView:     0,
		currentPhase:    PhaseNewView,
		height:          0,
		prepareVotes:    make(map[string]*Vote),
		preCommitVotes:  make(map[string]*Vote),
		commitVotes:     make(map[string]*Vote),
		myScheduleIndex: cfg.MyScheduleIndex,
		proposalCh:      make(chan *Proposal, 100),
		voteCh:          make(chan *Vote, 500),
		syncQCCh:        make(chan *QuorumCertificate, 50),
		OutgoingMsgCh:   make(chan *HotStuffMessage, 500),
		ctx:             ctx,
		logger:          logger,
	}

	return hs
}

// =============================================================================
// Public API (called by Validator)
// =============================================================================

// Run starts the HotStuff event loop. Blocks until ctx is cancelled.
func (hs *HotStuffEngine) Run() error {
	hs.logger.Info("HotStuff engine started",
		"validatorCount", hs.cfg.ValidatorCount,
		"quorumSize", hs.cfg.QuorumSize,
		"myAddr", hs.myAddr,
		"scheduleIndex", hs.myScheduleIndex,
	)

	// Start view timer for the initial view
	hs.resetViewTimer(0)

	for {
		select {
		case <-hs.ctx.Done():
			hs.logger.Info("HotStuff engine stopping")
			return nil

		case proposal := <-hs.proposalCh:
			hs.handleProposal(proposal)

		case vote := <-hs.voteCh:
			hs.handleVote(vote)

		case qc := <-hs.syncQCCh:
			hs.handleSync(qc)

		case <-hs.viewTimerCh():
			hs.handleViewTimeout()
		}
	}
}

// IsLeaderFor returns true if this validator is the leader for the given view.
func (hs *HotStuffEngine) IsLeaderFor(view uint64) bool {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return hs.cfg.IsLeader(view, hs.myScheduleIndex)
}

// GetCurrentView returns the current view number.
func (hs *HotStuffEngine) GetCurrentView() uint64 {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return hs.currentView
}

// GetCurrentPhase returns the current consensus phase.
func (hs *HotStuffEngine) GetCurrentPhase() Phase {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return hs.currentPhase
}

// GetHighestQC returns the highest QC this validator has seen (for sync).
func (hs *HotStuffEngine) GetHighestQC() *QuorumCertificate {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if hs.highestQC == nil {
		return nil
	}
	// Return a copy to avoid races
	qc := *hs.highestQC
	qc.SigsByAddr = copyStringMap(hs.highestQC.SigsByAddr)
	return &qc
}

// CreateProposal creates a new proposal for the current view.
// Called by the leader when it has certs to include.
func (hs *HotStuffEngine) CreateProposal(certs []SettlementCert) *Proposal {
	hs.mu.Lock()
	defer hs.mu.Unlock()

	parentQCHash := "0x" + strings.Repeat("0", 64) // genesis
	if hs.highestQC != nil {
		parentQCHash = hs.highestQC.BlockHash
	}

	prevProposalHash := "0x" + strings.Repeat("0", 64)
	if hs.currentProposal != nil {
		prevProposalHash = hs.currentProposal.BlockHash
	}

	p := &Proposal{
		ViewNumber:       hs.currentView,
		Proposer:         uint64(hs.myScheduleIndex),
		ParentQCHash:     parentQCHash,
		Height:           hs.height + 1,
		PrevProposalHash: prevProposalHash,
		TimestampMs:      time.Now().UnixMilli(),
		Certificates:     certs,
	}
	p.BlockHash = ComputeProposalHash(p)

	return p
}

// SubmitProposal queues a proposal received from a peer for processing.
func (hs *HotStuffEngine) SubmitProposal(proposal *Proposal) {
	select {
	case hs.proposalCh <- proposal:
	default:
		hs.logger.Warn("proposal channel full, dropping",
			"view", proposal.ViewNumber,
			"height", proposal.Height,
		)
	}
}

// SubmitVote queues a vote received from a peer for processing.
func (hs *HotStuffEngine) SubmitVote(vote *Vote) {
	select {
	case hs.voteCh <- vote:
	default:
		hs.logger.Warn("vote channel full, dropping",
			"type", vote.VoteType,
			"view", vote.ViewNumber,
			"from", vote.ValidatorAddr,
		)
	}
}

// SubmitSyncQC queues a QC received during sync/new-view for processing.
func (hs *HotStuffEngine) SubmitSyncQC(qc *QuorumCertificate) {
	select {
	case hs.syncQCCh <- qc:
	default:
		hs.logger.Debug("sync qc channel full, dropping")
	}
}

// SyncToView forces the engine to jump to a target view, updating highest QC.
func (hs *HotStuffEngine) SyncToView(targetView uint64, qc *QuorumCertificate) {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if qc != nil {
		hs.highestQC = qc
	}
	if targetView > hs.currentView {
		hs.currentView = targetView
		hs.currentPhase = PhaseNewView
		hs.currentProposal = nil
		hs.clearAllVotes()
		hs.resetViewTimer(0)
	}
}

// GetMetrics returns engine metrics for health checks.
func (hs *HotStuffEngine) GetMetrics() map[string]interface{} {
	hs.mu.Lock()
	defer hs.mu.Unlock()

	return map[string]interface{}{
		"view":           hs.currentView,
		"phase":          hs.currentPhase.String(),
		"height":         hs.height,
		"viewFailures":   hs.viewFailures,
		"prepareVotes":   len(hs.prepareVotes),
		"preCommitVotes": len(hs.preCommitVotes),
		"commitVotes":    len(hs.commitVotes),
		"hasHighestQC":   hs.highestQC != nil,
		"hasLockedQC":    hs.lockedQC != nil,
		"isLeader":       hs.cfg.IsLeader(hs.currentView, hs.myScheduleIndex),
	}
}

// =============================================================================
// Proposal Handling
// =============================================================================

// handleProposal processes an incoming proposal from the leader.
func (hs *HotStuffEngine) handleProposal(proposal *Proposal) {
	hs.mu.Lock()
	defer hs.mu.Unlock()

	// Recompute hash to verify integrity
	expectedHash := ComputeProposalHash(proposal)
	if proposal.BlockHash != expectedHash {
		hs.logger.Warn("proposal hash mismatch",
			"expected", expectedHash[:20],
			"got", proposal.BlockHash[:20],
		)
		return
	}

	// If we already have a proposal for this view, ignore duplicates
	if hs.currentProposal != nil && hs.currentProposal.ViewNumber == proposal.ViewNumber &&
		hs.currentProposal.BlockHash == proposal.BlockHash {
		hs.logger.Debug("duplicate proposal", "view", proposal.ViewNumber)
		return
	}

	// Validate parent QC
	if !hs.validateParentQC(proposal) {
		hs.logger.Warn("proposal parent QC validation failed",
			"view", proposal.ViewNumber,
			"parentQC", proposal.ParentQCHash[:20],
		)
		return
	}

	// Validate certificates
	for _, cert := range proposal.Certificates {
		if strings.EqualFold(hs.myAddr, cert.Solver) {
			hs.logger.Debug("skipping self-cert", "orderId", cert.OrderID[:20])
			continue
		}
		if !hs.validateCert(&cert) {
			hs.logger.Warn("proposal cert validation failed",
				"orderId", cert.OrderID[:20],
			)
			return
		}
	}

	hs.logger.Info("proposal accepted",
		"view", proposal.ViewNumber,
		"height", proposal.Height,
		"numCerts", len(proposal.Certificates),
		"proposer", proposal.Proposer,
	)

	hs.currentProposal = proposal
	if proposal.Height > hs.height {
		hs.height = proposal.Height
	}

	// Move to Prepare phase and vote
	hs.currentPhase = PhasePrepare
	hs.resetViewTimer(0)

	// Vote Prepare (async, outside lock via goroutine to avoid deadlock)
	go hs.voteAndBroadcast(Prepare, proposal)
}

// validateParentQC checks that the proposal's parent QC is known and valid.
func (hs *HotStuffEngine) validateParentQC(proposal *Proposal) bool {
	// Genesis block has no parent
	if proposal.ParentQCHash == "0x"+strings.Repeat("0", 64) {
		return true
	}

	// Check against our highest QC
	if hs.highestQC != nil && hs.highestQC.BlockHash == proposal.ParentQCHash {
		return true
	}

	// Check against our locked QC
	if hs.lockedQC != nil && hs.lockedQC.BlockHash == proposal.ParentQCHash {
		return true
	}

	return false
}

// validateCert checks that a settlement certificate is well-formed.
func (hs *HotStuffEngine) validateCert(cert *SettlementCert) bool {
	if cert.OrderID == "" || cert.Solver == "" || cert.FillTxHash == "" {
		return false
	}
	if cert.LockAmount == "" || cert.FillAmount == "" {
		return false
	}
	return true
}

// =============================================================================
// Vote Handling
// =============================================================================

// handleVote processes an incoming vote from a peer.
func (hs *HotStuffEngine) handleVote(vote *Vote) {
	hs.mu.Lock()

	// Verify the vote is for the current view
	if vote.ViewNumber != hs.currentView {
		hs.mu.Unlock()
		hs.logger.Debug("vote for wrong view",
			"voteView", vote.ViewNumber,
			"currentView", hs.currentView,
		)
		return
	}

	// Verify the vote signature
	if !hs.verifyVoteSignature(vote) {
		hs.mu.Unlock()
		hs.logger.Warn("invalid vote signature",
			"from", vote.ValidatorAddr,
			"type", vote.VoteType,
		)
		return
	}

	// Verify per-cert signatures
	if !hs.verifyCertSigs(vote) {
		hs.mu.Unlock()
		hs.logger.Warn("invalid cert signatures in vote",
			"from", vote.ValidatorAddr,
		)
		return
	}

	// Store vote by type
	switch vote.VoteType {
	case Prepare:
		hs.prepareVotes[strings.ToLower(vote.ValidatorAddr)] = vote
	case PreCommit:
		hs.preCommitVotes[strings.ToLower(vote.ValidatorAddr)] = vote
	case Commit:
		hs.commitVotes[strings.ToLower(vote.ValidatorAddr)] = vote
	}

	voteCount := hs.countVotes(vote.VoteType)
	needVotes := hs.cfg.QuorumSize
	hs.mu.Unlock()

	hs.logger.Debug("vote received",
		"type", vote.VoteType,
		"from", vote.ValidatorAddr[:10]+"...",
		"count", voteCount,
		"need", needVotes,
	)

	// Check if we've reached quorum
	if voteCount >= needVotes {
		hs.onQuorumReached(vote.VoteType)
	}
}

// verifyVoteSignature checks that the vote's ECDSA signature is valid and
// the signer is a known validator.
func (hs *HotStuffEngine) verifyVoteSignature(vote *Vote) bool {
	voteHash := ComputeVoteHash(vote.VoteType, vote.ViewNumber, vote.ProposalHash)

	sigHex := strings.TrimPrefix(vote.ECDSASig, "0x")
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != 65 {
		return false
	}

	// ecrecover: normalize v to {0, 1}
	sigCopy := make([]byte, 65)
	copy(sigCopy, sig)
	if sigCopy[64] >= 27 {
		sigCopy[64] -= 27
	}
	// v is now in {0, 1}

	pubKey, err := crypto.SigToPub(voteHash.Bytes(), sigCopy)
	if err != nil {
		return false
	}
	recovered := crypto.PubkeyToAddress(*pubKey)

	// Check recovered address matches claimed address
	return strings.EqualFold(recovered.Hex(), vote.ValidatorAddr)
}

// verifyCertSigs checks that all per-cert ECDSA signatures in the vote
// are valid and signed by the claimed validator.
//
// The vote carries its own CertData (orderId → {Solver, FillTxHash}), so this
// verification is self-contained — it does NOT depend on hs.currentProposal.
// This is essential in a P2P network where the vote may arrive before the
// proposal; rejecting it breaks quorum and prevents settlement.
func (hs *HotStuffEngine) verifyCertSigs(vote *Vote) bool {
	// Use vote's own CertData; fall back to currentProposal for backward compat
	certData := vote.CertData
	if certData == nil && hs.currentProposal != nil {
		certData = make(map[string]CertEntry)
		for _, cert := range hs.currentProposal.Certificates {
			certData[cert.OrderID] = CertEntry{Solver: cert.Solver, FillTxHash: cert.FillTxHash}
		}
	}
	if certData == nil {
		return false
	}

	for orderID, entry := range certData {
		// Solver skips per-cert sig for its own fill — self-certification prevention.
		// Only non-solver validators produce per-cert signatures.
		if strings.EqualFold(vote.ValidatorAddr, entry.Solver) {
			continue
		}
		certSigHex, ok := vote.CertSigs[orderID]
		if !ok {
			// Vote must include signatures for all certs (except self)
			return false
		}

		certSig, err := hex.DecodeString(strings.TrimPrefix(certSigHex, "0x"))
		if err != nil || len(certSig) != 65 {
			return false
		}

		// 2026-10-27 (P0-1): the HotStuff settlement path is retired — main.go wires
		// gossip + threshold signatures instead ("Settlement proofs use gossip +
		// threshold signatures — no HotStuff dependency"), and NewHotStuffEngine has
		// no call sites. The old preimage it used
		// (keccak256(orderId || solver || fillTxHash)) no longer matches the verifier,
		// so producing a per-cert signature here would yield a certificate that always
		// reverts on chain. Refuse loudly rather than emit a silently invalid signature.
		_ = orderID
		_ = entry
		_ = certSig
		return false
	}

	return true
}

// =============================================================================
// Voting (this validator produces votes)
// =============================================================================

// voteAndBroadcast creates a vote signed by this validator and broadcasts it.
// Must NOT be called with hs.mu held (ECDSA signing may be slow).
func (hs *HotStuffEngine) voteAndBroadcast(voteType VoteType, proposal *Proposal) {
	vote, err := hs.createVote(voteType, proposal)
	if err != nil {
		hs.logger.Error("create vote failed", "type", voteType, "error", err)
		return
	}

	// Also handle our own vote locally (don't wait for P2P loopback)
	hs.handleVote(vote)

	// Broadcast to peers
	hs.broadcastVote(vote)
}

// createVote produces a signed vote for the given proposal and vote type.
func (hs *HotStuffEngine) createVote(voteType VoteType, proposal *Proposal) (*Vote, error) {
	proposalHash := proposal.BlockHash
	voteHash := ComputeVoteHash(voteType, proposal.ViewNumber, proposalHash)

	// Sign the vote hash with ECDSA
	sig, err := crypto.Sign(voteHash.Bytes(), hs.privateKey)
	if err != nil {
		return nil, fmt.Errorf("sign vote hash: %w", err)
	}

	// Normalize v to {27, 28} for EIP-191 / ecrecover compatibility
	// (go-ethereum v1.17+ returns v ∈ {0, 1})
	if sig[64] < 27 {
		sig[64] += 27
	}

	// Produce per-cert ECDSA signatures and carry cert data for self-contained
	// verification. verifyCertSigs no longer depends on currentProposal —
	// the vote carries the cert data needed to independently verify each signature.
	certSigs := make(map[string]string)
	certData := make(map[string]CertEntry)
	for _, cert := range proposal.Certificates {
		// Always include cert data so receivers can verify sigs without currentProposal
		certData[cert.OrderID] = CertEntry{Solver: cert.Solver, FillTxHash: cert.FillTxHash}
		// Solver does NOT sign its own settlement cert — the per-cert signature
		// authorizes withdrawal, and self-certification is a conflict of interest.
		// Only non-solver validators produce per-cert signatures.
		//
		// 2026-10-27 (P0-1): this path is retired (see verifyCertSigs). The
		// certificate must be an EIP-712 Settlement digest over the order terms, and a
		// HotStuff CertEntry does not carry amount/recipient/destinationChainId, so the
		// preimage cannot be reconstructed here. Fail loudly instead of emitting a
		// signature that will never verify.
		if strings.EqualFold(hs.myAddr, cert.Solver) {
			continue
		}
		return nil, fmt.Errorf(
			"hotstuff: per-cert settlement signing is retired (order %s): use the gossip+threshold path in validator_engine",
			cert.OrderID)
	}

	vote := &Vote{
		VoteType:      voteType,
		ViewNumber:    proposal.ViewNumber,
		ValidatorAddr: hs.myAddr,
		ProposalHash:  proposalHash,
		ECDSASig:      "0x" + hex.EncodeToString(sig),
		CertSigs:      certSigs,
		CertData:      certData,
		VoteHash:      voteHash.Hex(),
	}

	return vote, nil
}

// =============================================================================
// Quorum Handling
// =============================================================================

// onQuorumReached is called when 2f+1 votes for a phase have been collected.
func (hs *HotStuffEngine) onQuorumReached(voteType VoteType) {
	hs.mu.Lock()

	switch voteType {
	case Prepare:
		// Form PrepareQC and advance to PreCommit
		qc := hs.formQC(Prepare)
		if qc == nil {
			hs.mu.Unlock()
			return
		}
		hs.prepareQC = qc
		hs.currentPhase = PhasePreCommit
		hs.resetViewTimer(0)
		proposal := hs.currentProposal
		hs.mu.Unlock()

		hs.logger.Info("PrepareQC formed, advancing to PreCommit",
			"view", qc.ViewNumber,
			"numVotes", len(qc.SigsByAddr),
		)

		go hs.voteAndBroadcast(PreCommit, proposal)

	case PreCommit:
		// Form PreCommitQC and advance to Commit
		qc := hs.formQC(PreCommit)
		if qc == nil {
			hs.mu.Unlock()
			return
		}
		hs.lockedQC = qc // Lock on PreCommitQC
		hs.currentPhase = PhaseCommit
		hs.resetViewTimer(0)
		proposal := hs.currentProposal
		hs.mu.Unlock()

		hs.logger.Info("PreCommitQC formed, advancing to Commit",
			"view", qc.ViewNumber,
			"numVotes", len(qc.SigsByAddr),
		)

		go hs.voteAndBroadcast(Commit, proposal)

	case Commit:
		// Form CommitQC → block is decided
		qc := hs.formQC(Commit)
		if qc == nil {
			hs.mu.Unlock()
			return
		}
		hs.highestQC = qc
		hs.currentPhase = PhaseDecide
		proposal := hs.currentProposal
		hs.mu.Unlock()

		hs.logger.Info("CommitQC formed — BLOCK DECIDED",
			"view", qc.ViewNumber,
			"height", proposal.Height,
			"numCerts", len(proposal.Certificates),
			"numVotes", len(qc.SigsByAddr),
		)

		// Fire the decide callback
		if hs.OnBlockDecided != nil {
			hs.OnBlockDecided(proposal, qc)
		}

		// Advance to next view
		hs.advanceView()

	default:
		hs.mu.Unlock()
	}
}

// formQC creates a QuorumCertificate from collected votes for a given phase.
// Must be called with hs.mu held.
func (hs *HotStuffEngine) formQC(voteType VoteType) *QuorumCertificate {
	votes := hs.getVotesForType(voteType)
	if uint64(len(votes)) < hs.cfg.QuorumSize {
		return nil
	}

	sigsByAddr := make(map[string]string)
	certSigs := make(map[string]map[string]string)

	// Collect vote signatures and per-cert signatures
	for _, vote := range votes {
		addr := strings.ToLower(vote.ValidatorAddr)
		sigsByAddr[addr] = vote.ECDSASig

		for orderID, certSig := range vote.CertSigs {
			if certSigs[orderID] == nil {
				certSigs[orderID] = make(map[string]string)
			}
			certSigs[orderID][addr] = certSig
		}
	}

	blockHash := ""
	if hs.currentProposal != nil {
		blockHash = hs.currentProposal.BlockHash
	}

	qc := &QuorumCertificate{
		ViewNumber: hs.currentView,
		BlockHash:  blockHash,
		SigsByAddr: sigsByAddr,
		CertSigs:   certSigs,
		Type:       voteType,
	}

	// Clear phase-specific votes to free memory
	hs.clearVotes(voteType)

	return qc
}

// =============================================================================
// View Management
// =============================================================================

// advanceView moves to the next view.
func (hs *HotStuffEngine) advanceView() {
	hs.mu.Lock()
	defer hs.mu.Unlock()

	hs.currentView++
	hs.currentPhase = PhaseNewView
	hs.currentProposal = nil
	hs.clearAllVotes()
	hs.viewFailures = 0

	hs.logger.Debug("advanced to next view", "view", hs.currentView)

	hs.resetViewTimer(0)
}

// handleViewTimeout is called when the view timer expires.
func (hs *HotStuffEngine) handleViewTimeout() {
	hs.mu.Lock()

	// Only act if we're still in the same view
	hs.viewFailures++
	hs.currentView++
	hs.currentPhase = PhaseNewView
	hs.currentProposal = nil
	hs.clearAllVotes()

	newView := hs.currentView

	hs.logger.Warn("view timeout — advancing view",
		"newView", newView,
		"consecutiveFailures", hs.viewFailures,
	)

	// Send NewView message with our highest QC
	highestQC := hs.highestQC
	hs.mu.Unlock()

	hs.broadcastNewView(newView, highestQC)

	hs.mu.Lock()
	hs.resetViewTimer(hs.viewFailures)
	hs.mu.Unlock()
}

// resetViewTimer (re)starts the view timeout timer.
// Must be called with hs.mu held.
func (hs *HotStuffEngine) resetViewTimer(failures int) {
	timeout := time.Duration(hs.cfg.GetViewTimeout(failures)) * time.Millisecond
	if hs.viewTimer == nil {
		hs.viewTimer = time.NewTimer(timeout)
	} else {
		if !hs.viewTimer.Stop() {
			select {
			case <-hs.viewTimer.C:
			default:
			}
		}
		hs.viewTimer.Reset(timeout)
	}
}

// viewTimerCh returns the view timer's channel, or nil if the timer is not set.
func (hs *HotStuffEngine) viewTimerCh() <-chan time.Time {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if hs.viewTimer == nil {
		// Return a nil channel (never fires)
		return nil
	}
	return hs.viewTimer.C
}

// =============================================================================
// Broadcast Helpers
// =============================================================================

// broadcastProposal sends a proposal to all peers via OutgoingMsgCh.
func (hs *HotStuffEngine) broadcastProposal(proposal *Proposal) {
	msg := &HotStuffMessage{
		Type:      MsgProposal,
		From:      uint64(hs.myScheduleIndex),
		FromAddr:  hs.myAddr,
		Timestamp: time.Now().UnixMilli(),
		Proposal:  proposal,
	}

	select {
	case hs.OutgoingMsgCh <- msg:
	default:
		hs.logger.Warn("outgoing channel full, dropping proposal broadcast")
	}
}

// broadcastVote sends a vote to all peers via OutgoingMsgCh.
func (hs *HotStuffEngine) broadcastVote(vote *Vote) {
	msg := &HotStuffMessage{
		Type:      MsgVote,
		From:      uint64(hs.myScheduleIndex),
		FromAddr:  hs.myAddr,
		Timestamp: time.Now().UnixMilli(),
		Vote:      vote,
	}

	select {
	case hs.OutgoingMsgCh <- msg:
	default:
		hs.logger.Warn("outgoing channel full, dropping vote broadcast")
	}
}

// broadcastNewView sends a new-view notification with our highest QC.
func (hs *HotStuffEngine) broadcastNewView(view uint64, qc *QuorumCertificate) {
	msg := &HotStuffMessage{
		Type:       MsgNewView,
		From:       uint64(hs.myScheduleIndex),
		FromAddr:   hs.myAddr,
		Timestamp:  time.Now().UnixMilli(),
		NewViewNum: view,
		SyncQC:     qc,
	}

	select {
	case hs.OutgoingMsgCh <- msg:
	default:
		hs.logger.Warn("outgoing channel full, dropping new-view broadcast")
	}
}

// =============================================================================
// Sync
// =============================================================================

// handleSync processes a QC received via sync or new-view message.
func (hs *HotStuffEngine) handleSync(qc *QuorumCertificate) {
	hs.mu.Lock()
	defer hs.mu.Unlock()

	if qc == nil {
		return
	}

	// Update highest QC if this one is newer
	if hs.highestQC == nil || qc.ViewNumber > hs.highestQC.ViewNumber {
		hs.highestQC = qc
		hs.logger.Debug("updated highest QC via sync",
			"view", qc.ViewNumber,
		)
	}

	// If we're behind, jump to this view
	if qc.ViewNumber > hs.currentView {
		hs.currentView = qc.ViewNumber
		hs.currentPhase = PhaseNewView
		hs.currentProposal = nil
		hs.clearAllVotes()
		hs.logger.Info("synced to newer view",
			"view", qc.ViewNumber,
		)
	}
}

// =============================================================================
// Vote Collection Helpers
// =============================================================================

func (hs *HotStuffEngine) getVotesForType(voteType VoteType) map[string]*Vote {
	switch voteType {
	case Prepare:
		return hs.prepareVotes
	case PreCommit:
		return hs.preCommitVotes
	case Commit:
		return hs.commitVotes
	default:
		return nil
	}
}

func (hs *HotStuffEngine) countVotes(voteType VoteType) uint64 {
	return uint64(len(hs.getVotesForType(voteType)))
}

func (hs *HotStuffEngine) clearVotes(voteType VoteType) {
	switch voteType {
	case Prepare:
		hs.prepareVotes = make(map[string]*Vote)
	case PreCommit:
		hs.preCommitVotes = make(map[string]*Vote)
	case Commit:
		hs.commitVotes = make(map[string]*Vote)
	}
}

func (hs *HotStuffEngine) clearAllVotes() {
	hs.prepareVotes = make(map[string]*Vote)
	hs.preCommitVotes = make(map[string]*Vote)
	hs.commitVotes = make(map[string]*Vote)
}

// =============================================================================
// Utility
// =============================================================================

func copyStringMap(src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
