package main

import "math/big"

// =============================================================================
// Unified Configuration
// =============================================================================

// ChainConfig holds per-chain RPC and risk parameters.
type ChainConfig struct {
	ChainID       uint64 `json:"chainId"`
	Name          string `json:"name"`
	RpcURL        string `json:"rpcUrl"`
	Confirmations uint64 `json:"confirmations"` // 极低风险所需确认数
	MaxGasGwei    int64  `json:"maxGasGwei"`    // 超过此 gas 价格不接单
	// Finality 风险分档（单位：区块数）
	HighRiskConf   uint64 `json:"highRiskConf"`
	MediumRiskConf uint64 `json:"mediumRiskConf"`
	LowRiskConf    uint64 `json:"lowRiskConf"`
	// ProfitMultiplier 按风险等级调整 minProfit
	HighRiskMultiplier   float64 `json:"highRiskMultiplier"`
	MediumRiskMultiplier float64 `json:"mediumRiskMultiplier"`
	LowRiskMultiplier    float64 `json:"lowRiskMultiplier"`
}

// PeerNode represents another dualpath node in the network.
type PeerNode struct {
	Address        string `json:"address"`        // EOA 地址 (0x...)
	URL            string `json:"url"`            // HTTP 端点
	ValidatorIndex uint64 `json:"validatorIndex"` // 验证者编号 (1-based)
}

// DualPathNodeConfig is the unified config for a dualpath node.
type DualPathNodeConfig struct {
	NodeID       string `json:"nodeId"`
	PrivateKey   string `json:"privateKey"` // 0x-prefixed ECDSA key
	DBPath       string `json:"dbPath"`
	APIPort      int    `json:"apiPort"`

	// Solver parameters
	MinProfitWei string `json:"minProfitWei"`
	MaxAmountWei string `json:"maxAmountWei"`
	DiscountBps  int64  `json:"discountBps"` // 默认手续费折让基点 (e.g. 500 = 5%)

	// Chain connections
	SourceChain  ChainConfig   `json:"sourceChain"`
	TargetChains []ChainConfig `json:"targetChains"`

	// Contracts
	Contracts struct {
		OrderBook      string            `json:"orderBook"`
		SolverRegistry string            `json:"solverRegistry"`
		Verifier       string            `json:"verifier"`
		FillVaults      map[uint64]string `json:"fillVaults"` // chainId -> address
	} `json:"contracts"`

	// Peer network
	Peers     []PeerNode `json:"peers"`
	Threshold uint64     `json:"threshold"` // 门限签名所需最少份额数

	// HotStuff BFT consensus
	HotStuff *HotStuffValidatorConfig `json:"hotStuff,omitempty"`

	// Solver selection: claim-based (solvers opt-in after risk assessment, validators pick best)
	SolverSelection *SolverSelectionConfig `json:"solverSelection,omitempty"`
}

// HotStuffValidatorConfig holds HotStuff BFT parameters.
type HotStuffValidatorConfig struct {
	ValidatorCount     uint64   `json:"validatorCount"`
	FaultTolerance     uint64   `json:"faultTolerance"`
	QuorumSize         uint64   `json:"quorumSize"`
	BaseViewTimeoutMs  int64    `json:"baseViewTimeoutMs"`
	MaxViewTimeoutMs   int64    `json:"maxViewTimeoutMs"`
	LeaderSchedule     []uint64 `json:"leaderSchedule"`
	MyScheduleIndex    int      `json:"myScheduleIndex"`
	ProposalIntervalMs int64    `json:"proposalIntervalMs"`
	MaxCertsPerProposal int    `json:"maxCertsPerProposal"`
}

// =============================================================================
// Order Statuses
// =============================================================================

const (
	StatusPending     = "PENDING"
	StatusAssessing   = "ASSESSING"
	StatusClaimed     = "CLAIMED"      // Solver 已通过风险评估，主动提出接单
	StatusAssigned    = "ASSIGNED"     // 验证者网络从 claimants 中选出获胜者
	StatusRejected    = "REJECTED"
	StatusFilling     = "FILLING"
	StatusFilled      = "FILLED"
	StatusAwaitingSig = "AWAITING_SIG"
	StatusSettling    = "SETTLING"
	StatusSettled     = "SETTLED"
	StatusFailed      = "FAILED"
)

// =============================================================================
// Storage Types
// =============================================================================

// StoredOrder tracks an order through its lifecycle (solver-side).
type StoredOrder struct {
	OrderID      string `json:"orderId"`
	User         string `json:"user"`
	Token        string `json:"token"`
	Amount       string `json:"amount"`
	Fee          string `json:"fee"`
	TargetChain  uint64 `json:"targetChain"`
	Recipient    string `json:"recipient"`
	Solver       string `json:"solver"`
	Status       string `json:"status"`
	SourceTxHash string `json:"sourceTxHash"`
	SourceBlock  uint64 `json:"sourceBlock"`
	FillTxHash   string `json:"fillTxHash,omitempty"`
	SettleTxHash string `json:"settleTxHash,omitempty"`
	Signature    string `json:"signature,omitempty"`
	CreatedAt    int64  `json:"createdAt"`
	FilledAt     int64  `json:"filledAt,omitempty"`
	SettledAt    int64  `json:"settledAt,omitempty"`
	Timeout      int64  `json:"timeout"`
	RetryCount   int    `json:"retryCount"`
	Error        string `json:"error,omitempty"`
}

// StoredLock represents a source-chain lock event observed by the validator engine.
type StoredLock struct {
	OrderID      string `json:"orderId"`
	User         string `json:"user"`
	Amount       string `json:"amount"`
	TargetChain  uint64 `json:"targetChain"`
	Recipient    string `json:"recipient"`
	SourceTxHash string `json:"sourceTxHash"`
	SourceBlock  uint64 `json:"sourceBlock"`
	Verified     bool   `json:"verified"`
	CreatedAt    int64  `json:"createdAt"`
}

// StoredFill represents a target-chain fill event observed by the validator engine.
type StoredFill struct {
	OrderID       string `json:"orderId"`
	Solver        string `json:"solver"`
	Token         string `json:"token"`
	Amount        string `json:"amount"`
	Recipient     string `json:"recipient"`
	SourceChainID uint64 `json:"sourceChainId"`
	FillTxHash    string `json:"fillTxHash"`
	FillBlock     uint64 `json:"fillBlock"`
	FillTx        string `json:"fillTx"`
	Verified      bool   `json:"verified"`
	CreatedAt     int64  `json:"createdAt"`
}

// StoredSignature records a validator's ECDSA signature for a settlement.
type StoredSignature struct {
	OrderID    string `json:"orderId"`
	Signer     string `json:"signer"`
	Signature  string `json:"signature"`
	ReceivedAt int64  `json:"receivedAt"`
}

// =============================================================================
// Event Types
// =============================================================================

// OrderLockedEvent is emitted by OrderBook when a user locks funds.
type OrderLockedEvent struct {
	OrderID  string
	User     string
	Amount   *big.Int
	BlockNum uint64
	TxHash   string
	LogIndex uint
}

// OrderFilledEvent is emitted by FillVault when a solver fills an order.
type OrderFilledEvent struct {
	OrderID       string
	Solver        string
	Token         string
	Amount        *big.Int
	Recipient     string
	SourceChainID uint64
	FillTxHash    string
	BlockNum      uint64
	TxHash        string
}

// ClaimFinalizedEvent is emitted by OrderBook when the bidding window closes.
type ClaimFinalizedEvent struct {
	OrderID string
	Winner  string
}

// =============================================================================
// Signature / Proof Types
// =============================================================================

// SettlementProof is the aggregated ECDSA multi-signature proof pushed to the solver.
// In the merged architecture, this is extracted locally from HotStuff QC rather than
// received via HTTP.
type SettlementProof struct {
	OrderID    string `json:"orderId"`
	Solver     string `json:"solver"`
	FillTxHash string `json:"fillTxHash"`
	Signature  string `json:"signature"` // N × 65-byte ECDSA 签名拼接 hex (排序后)
}

// WinnerConfirmation collects fast-path ECDSA signatures from validators
// confirming the auction winner identity.
type WinnerConfirmation struct {
	OrderID   string `json:"orderId"`
	Winner    string `json:"winner"`
	ChainID   uint64 `json:"chainId"`
	Signer    string `json:"signer"`
	Signature string `json:"signature"` // ECDSA sig (65 bytes hex)
}

// =============================================================================
// HotStuff Consensus Types (from validator_service/hotstuff_types.go)
// =============================================================================

// Phase represents a stage in the HotStuff consensus protocol.
type Phase int

const (
	PhaseNewView   Phase = iota
	PhasePrepare
	PhasePreCommit
	PhaseCommit
	PhaseDecide
)

func (p Phase) String() string {
	switch p {
	case PhaseNewView:
		return "NewView"
	case PhasePrepare:
		return "Prepare"
	case PhasePreCommit:
		return "PreCommit"
	case PhaseCommit:
		return "Commit"
	case PhaseDecide:
		return "Decide"
	default:
		return "Unknown"
	}
}

// VoteType indicates which consensus round a vote belongs to.
type VoteType int

const (
	Prepare   VoteType = iota
	PreCommit
	Commit
)

func (vt VoteType) String() string {
	switch vt {
	case Prepare:
		return "Prepare"
	case PreCommit:
		return "PreCommit"
	case Commit:
		return "Commit"
	default:
		return "Unknown"
	}
}

// MsgType identifies the type of a HotStuff P2P message.
type MsgType int

const (
	MsgProposal     MsgType = iota
	MsgVote
	MsgNewView
	MsgSyncRequest
	MsgSyncResponse
)

func (mt MsgType) String() string {
	switch mt {
	case MsgProposal:
		return "Proposal"
	case MsgVote:
		return "Vote"
	case MsgNewView:
		return "NewView"
	case MsgSyncRequest:
		return "SyncRequest"
	case MsgSyncResponse:
		return "SyncResponse"
	default:
		return "Unknown"
	}
}

// SettlementCert represents a matched lock-fill pair that needs BFT consensus.
type SettlementCert struct {
	OrderID    string `json:"orderId"`
	Solver     string `json:"solver"`
	FillTxHash string `json:"fillTxHash"`
	LockAmount string `json:"lockAmount"`
	FillAmount string `json:"fillAmount"`
	User       string `json:"user"`
	Recipient  string `json:"recipient"`
	Endpoint   string `json:"endpoint"` // deprecated in merged architecture
}

// Proposal is a block proposed by the HotStuff leader.
type Proposal struct {
	ViewNumber       uint64           `json:"viewNumber"`
	Proposer         uint64           `json:"proposer"`
	ParentQCHash     string           `json:"parentQC"`
	Height           uint64           `json:"height"`
	PrevProposalHash string           `json:"prevProposalHash"`
	TimestampMs      int64            `json:"timestampMs"`
	Certificates     []SettlementCert `json:"certificates"`
	BlockHash        string           `json:"blockHash"`
}

// CertEntry carries the data needed to verify a per-cert ECDSA signature.
// Embedded in Vote so verifyCertSigs can validate independently of currentProposal.
type CertEntry struct {
	Solver     string `json:"solver"`
	FillTxHash string `json:"fillTxHash"`
}

// Vote is a validator's vote on a proposal.
type Vote struct {
	VoteType      VoteType             `json:"voteType"`
	ViewNumber    uint64               `json:"viewNumber"`
	ValidatorAddr string               `json:"validatorAddr"`
	ProposalHash  string               `json:"proposalHash"`
	ECDSASig      string               `json:"signature"`
	CertSigs      map[string]string    `json:"certSigs"`
	CertData      map[string]CertEntry `json:"certData"` // orderId → {Solver, FillTxHash}
	VoteHash      string               `json:"voteHash,omitempty"`
}

// QuorumCertificate is the BFT proof that 2f+1 validators agreed.
type QuorumCertificate struct {
	ViewNumber uint64                       `json:"viewNumber"`
	BlockHash  string                       `json:"blockHash"`
	SigsByAddr map[string]string            `json:"-"`
	CertSigs   map[string]map[string]string `json:"-"`
	Type       VoteType                     `json:"type"`
}

// HotStuffMessage is the wire format for P2P communication.
type HotStuffMessage struct {
	Type       MsgType            `json:"type"`
	From       uint64             `json:"from"`
	FromAddr   string             `json:"fromAddr"`
	Timestamp  int64              `json:"timestamp"`
	Proposal   *Proposal          `json:"proposal,omitempty"`
	Vote       *Vote              `json:"vote,omitempty"`
	NewViewNum uint64             `json:"newViewNum,omitempty"`
	SyncQC     *QuorumCertificate `json:"syncQc,omitempty"`
}

// HotStuffConfig holds BFT consensus parameters.
type HotStuffConfig struct {
	ValidatorCount      uint64   `json:"validatorCount"`
	FaultTolerance      uint64   `json:"faultTolerance"`
	QuorumSize          uint64   `json:"quorumSize"`
	BaseViewTimeoutMs   int64    `json:"baseViewTimeoutMs"`
	MaxViewTimeoutMs    int64    `json:"maxViewTimeoutMs"`
	LeaderSchedule      []uint64 `json:"leaderSchedule"`
	MyScheduleIndex     int      `json:"myScheduleIndex"`
	ProposalIntervalMs  int64    `json:"proposalIntervalMs"`
	MaxCertsPerProposal int      `json:"maxCertsPerProposal"`
}

// GetViewTimeout returns the view timeout with exponential backoff.
func (c *HotStuffConfig) GetViewTimeout(consecutiveViewFailures int) int64 {
	timeout := c.BaseViewTimeoutMs
	for i := 0; i < consecutiveViewFailures && timeout < c.MaxViewTimeoutMs; i++ {
		timeout *= 2
	}
	if timeout > c.MaxViewTimeoutMs {
		timeout = c.MaxViewTimeoutMs
	}
	return timeout
}

// IsLeader checks whether the given validator index is the leader for the given view.
func (c *HotStuffConfig) IsLeader(view uint64, validatorIndex int) bool {
	if len(c.LeaderSchedule) == 0 {
		return false
	}
	leaderIdx := int(view % uint64(len(c.LeaderSchedule)))
	return c.LeaderSchedule[leaderIdx] == uint64(validatorIndex)
}

// LeaderForView returns the validator index that is the leader for the given view.
func (c *HotStuffConfig) LeaderForView(view uint64) uint64 {
	if len(c.LeaderSchedule) == 0 {
		return 0
	}
	return c.LeaderSchedule[view%uint64(len(c.LeaderSchedule))]
}

// =============================================================================
// Solver Selection Types (claim-based: solvers opt-in, validators pick best)
// =============================================================================

// SolverSelectionConfig enables claim-based solver selection.
// Each solver independently assesses risk. Those who pass submit a signed
// OrderClaim. Validators collect claims, then select the best solver from
// among claimants. Risk-averse solvers naturally claim later (they wait for
// more confirmations), creating a time-based risk hierarchy.
type SolverSelectionConfig struct {
	Enabled              bool   `json:"enabled"`
	ClaimWindowMs        int64  `json:"claimWindowMs"`        // 收集 claims 的时间窗口 (ms), 0 = 使用默认
	MinStakeForSelection uint64 `json:"minStakeForSelection"`
	MinReputation        uint64 `json:"minReputation"`
}

// OrderClaim is gossiped by a solver who passed risk assessment and wants
// to take an order. The solver signs it with its own ECDSA key. Validators
// verify the signature, collect claims, and select the winner.
type OrderClaim struct {
	OrderID     string `json:"orderId"`
	Solver      string `json:"solver"`
	FeeDiscount int64  `json:"feeDiscount"` // 手续费折让基点 (e.g. 500 = 5%)
	Endpoint    string `json:"endpoint"`
	Signer      string `json:"signer"`    // must equal Solver
	Signature   string `json:"signature"` // ECDSA over (orderId, solver, feeDiscount)
}

// SolverAssignment is gossiped among validators to confirm the winner selection.
// After the claim window closes, validators pick the best solver from claimants,
// sign the selection, and submit assignSolver on-chain.
type SolverAssignment struct {
	OrderID   string `json:"orderId"`
	Solver    string `json:"solver"`
	Endpoint  string `json:"endpoint"`
	ChainID   uint64 `json:"chainId"`
	Signer    string `json:"signer"`
	Signature string `json:"signature"`
}

// SettlementSigMessage is gossiped among validators for settlement proof generation.
// Replaces the HotStuff BFT consensus layer — settlement certs don't need total ordering.
type SettlementSigMessage struct {
	OrderID    string `json:"orderId"`
	Solver     string `json:"solver"`
	FillTxHash string `json:"fillTxHash"`
	Endpoint   string `json:"endpoint"`
	Signer     string `json:"signer"`
	Signature  string `json:"signature"`
}

// settlementSigState tracks signature collection for a settlement proof.
type settlementSigState struct {
	solver     string
	fillTxHash string
	endpoint   string
	sigs       map[string]string // signerAddr → sigHex
}

// SolverAssignedEvent 验证者网络快速指派事件
type SolverAssignedEvent struct {
	OrderID  string
	Solver   string
	Endpoint string
	BlockNum uint64
	TxHash   string
}

// assignmentState tracks signature collection for solver assignment.
type assignmentState struct {
	solver   string
	endpoint string
	sigs     map[string]string // signerAddr → sigHex
}

// =============================================================================
// Reputation Update Types
// =============================================================================

// ReputationUpdate is gossiped among validators for batch reputation scoring.
type ReputationUpdate struct {
	Nonce        uint64   `json:"nonce"`
	Participants []string `json:"participants"`
	Deltas       []string `json:"deltas"`
	ChainID      uint64   `json:"chainId"`
	Signer       string   `json:"signer"`
	Signature    string   `json:"signature"`
}

// reputationState tracks signature collection for a reputation update.
type reputationState struct {
	participants []string
	deltas       []string
	sigs         map[string]string // signerAddr → sigHex
}
