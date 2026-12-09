package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"time"
)

const (
	p2pMaxRetries  = 3
	p2pRetryBase   = 50 * time.Millisecond
	p2pHTTPTimeout = 3 * time.Second
)

var p2pClient = &http.Client{Timeout: p2pHTTPTimeout}

// =============================================================================
// P2P Server
// =============================================================================

func (sv *DualPathNode) startAPI() {
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/fastpath/signature", sv.handleFastPathSignature)
	mux.HandleFunc("/v2/batch/sign", sv.handleBatchSign)
	mux.HandleFunc("/v2/certificate/share", sv.handleCommitteeShare)
	mux.HandleFunc("/v2/certificate/proof", sv.handleCommitteeProof)
	mux.HandleFunc("/v1/order/claim", sv.handleOrderClaim)
	mux.HandleFunc("/v1/assignment/signature", sv.handleAssignmentSignature)
	// 2026-10-24 (A): 验证者把"你被指派了"直接推给赢家 solver。
	// 此前只有"本节点就是赢家"时才有 in-process 通知（validator_engine.go 的
	// strings.EqualFold(solver, ve.fromAddr)），隐含要求"solver 必须同时是验证者"；
	// 否则赢家只能靠链上轮询发现指派，白白多等一个出块周期。
	mux.HandleFunc("/v1/assignment/assigned", sv.handleAssignedNotify)

	mux.HandleFunc("/v1/settlement/signature", sv.handleSettlementSig)
	mux.HandleFunc("/v1/settlement-proof", sv.handleSettlementProof)
	mux.HandleFunc("/v1/health", sv.handleHealth)

	addr := fmt.Sprintf(":%d", sv.cfg.APIPort)
	slog.Info("p2p api listening", "addr", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		slog.Error("api server error", "error", err)
	}
}

// =============================================================================
// Fast Path Handlers
// =============================================================================

func (sv *DualPathNode) handleFastPathSignature(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var wc WinnerConfirmation
	if err := json.NewDecoder(r.Body).Decode(&wc); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	// 赢家确认属于"选主语句"，用独立 structType，不能与结算证书互换（P0-2）
	msgHash, dErr := sv.cfg.AssignmentDigest(wc.OrderID, wc.Winner, wc.ChainID)
	if dErr != nil {
		http.Error(w, "cannot compute assignment digest: "+dErr.Error(), 400)
		return
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(wc.Signature, "0x"))
	if err != nil || len(sig) != 65 {
		http.Error(w, "invalid signature format", 400)
		return
	}
	recovered, err := RecoverSigner(msgHash, sig)
	if err != nil || !strings.EqualFold(recovered.Hex(), wc.Signer) {
		http.Error(w, "invalid signature", 400)
		return
	}
	_, known := sv.validatorSet[strings.ToLower(wc.Signer)]
	if !known {
		http.Error(w, "unknown validator", 403)
		return
	}
	count := sv.validator.StoreFastPathSig(wc.OrderID, strings.ToLower(wc.Signer), wc.Signature)
	slog.Debug("fast path sig received", "orderId", shortID(wc.OrderID), "count", count)
	w.WriteHeader(200)
	w.Write([]byte(`{"status":"ok"}`))
}

// handleAssignedNotify receives a direct "you have been assigned order X" notification
// from a validator, so the winning solver can start filling without waiting for the
// on-chain assignment to be mined (2026-10-24, A).
func (sv *DualPathNode) handleAssignedNotify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		OrderID string `json:"orderId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.OrderID == "" {
		http.Error(w, "bad request", 400)
		return
	}
	slog.Info("p2p: assignment notify received", "orderId", shortID(body.OrderID))
	sv.solver.NotifyAssignedIfUnfilled(body.OrderID)
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "accepted"})
}

func (sv *DualPathNode) handleAssignmentSignature(w http.ResponseWriter, r *http.Request) {
	if sv.cfg.Committee != nil {
		http.Error(w, "legacy signatures disabled in V2", 400)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var assignment SolverAssignment
	if err := json.NewDecoder(r.Body).Decode(&assignment); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	// 选主/赢家确认使用独立 structType，与结算证书不可互换（P0-2）
	msgHash, dErr := sv.cfg.AssignmentDigest(assignment.OrderID, assignment.Solver, assignment.ChainID)
	if dErr != nil {
		http.Error(w, "cannot compute assignment digest: "+dErr.Error(), 400)
		return
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(assignment.Signature, "0x"))
	if err != nil || len(sig) != 65 {
		http.Error(w, "invalid signature format", 400)
		return
	}
	recovered, err := RecoverSigner(msgHash, sig)
	if err != nil || !strings.EqualFold(recovered.Hex(), assignment.Signer) {
		http.Error(w, "invalid signature", 400)
		return
	}
	_, known := sv.validatorSet[strings.ToLower(assignment.Signer)]
	if !known {
		http.Error(w, "unknown validator", 403)
		return
	}
	count := sv.validator.StoreAssignmentSig(assignment.OrderID, strings.ToLower(assignment.Signer), assignment.Signature, assignment.Solver, assignment.Endpoint)
	slog.Debug("p2p: assignment sig received", "orderId", shortID(assignment.OrderID), "count", count)
	w.WriteHeader(200)
	w.Write([]byte(`{"status":"ok"}`))
}

// =============================================================================
// Health & Settlement Proof
// =============================================================================

func (sv *DualPathNode) handleSettlementSig(w http.ResponseWriter, r *http.Request) {
	if sv.cfg.Committee != nil {
		http.Error(w, "legacy signatures disabled in V2", 400)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var msg SettlementSigMessage
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	// Verify signature over the full EIP-712 settlement term set (P0-1).
	// A message that omits amount/recipient/destinationChain cannot reproduce the
	// digest and is rejected here rather than silently producing a useless cert.
	amount, ok := new(big.Int).SetString(msg.Amount, 10)
	if !ok {
		http.Error(w, "invalid settlement amount", 400)
		return
	}
	msgHash, dErr := sv.cfg.SettlementDigest(SettlementTerms{
		OrderID:            msg.OrderID,
		Solver:             msg.Solver,
		FillTxHash:         msg.FillTxHash,
		Amount:             amount,
		Recipient:          msg.Recipient,
		DestinationChainID: msg.DestinationChain,
	})
	if dErr != nil {
		http.Error(w, "cannot compute settlement digest: "+dErr.Error(), 400)
		return
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(msg.Signature, "0x"))
	if err != nil || len(sig) != 65 {
		http.Error(w, "invalid signature format", 400)
		return
	}
	recovered, err := RecoverSigner(msgHash, sig)
	if err != nil || !strings.EqualFold(recovered.Hex(), msg.Signer) {
		http.Error(w, "invalid signature", 400)
		return
	}
	count := sv.validator.StoreSettlementSig(msg.OrderID, msg.Solver, msg.FillTxHash, msg.Endpoint,
		strings.ToLower(msg.Signer), msg.Signature)
	slog.Debug("p2p: settlement sig received",
		"orderId", shortID(msg.OrderID), "count", count)
	w.WriteHeader(200)
	w.Write([]byte(`{"status":"ok"}`))
}

func (sv *DualPathNode) handleSettlementProof(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var proof SettlementProof
	if err := json.NewDecoder(r.Body).Decode(&proof); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	slog.Info("p2p: received settlement proof", "orderId", shortID(proof.OrderID))
	sv.solver.OnSettlementProofReady(proof.OrderID, proof.Signature)
	w.WriteHeader(202)
	w.Write([]byte(`{"accepted":true}`))
}

func (sv *DualPathNode) handleHealth(w http.ResponseWriter, r *http.Request) {
	info := map[string]interface{}{
		"status":  "ok",
		"nodeId":  sv.cfg.NodeID,
		"address": sv.fromAddr.Hex(),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(info)
}

// =============================================================================
// Outbound P2P
// =============================================================================

func (sv *DualPathNode) broadcastFastPathSig(orderID, winner, sigHex string) {
	body, _ := json.Marshal(WinnerConfirmation{OrderID: orderID, Winner: winner, ChainID: sv.cfg.SourceChain.ChainID, Signer: sv.fromAddr.Hex(), Signature: sigHex})
	for _, peer := range sv.cfg.Peers {
		go func(p PeerNode) {
			url := fmt.Sprintf("%s/v1/fastpath/signature", p.URL)
			for i := 0; i < p2pMaxRetries; i++ {
				resp, err := p2pClient.Post(url, "application/json", bytes.NewReader(body))
				if err == nil {
					resp.Body.Close()
					return
				}
				if i < p2pMaxRetries-1 {
					time.Sleep(p2pRetryBase * time.Duration(1<<i))
				}
			}
		}(peer)
	}
}

func (sv *DualPathNode) sendWithRetry(peer PeerNode, path string, body []byte, msgType MsgType) {
	url := fmt.Sprintf("%s%s", peer.URL, path)
	for i := 0; i < p2pMaxRetries; i++ {
		resp, err := p2pClient.Post(url, "application/json", bytes.NewReader(body))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return
			}
		}
		if i < p2pMaxRetries-1 {
			time.Sleep(p2pRetryBase * time.Duration(1<<i))
		}
	}
	slog.Debug("p2p: send failed after retries", "peer", peer.URL[7:], "type", msgType)
}

// =============================================================================
// Order Claim Handler (claim-based solver selection)
// =============================================================================

func (sv *DualPathNode) handleOrderClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var claim OrderClaim
	if err := json.NewDecoder(r.Body).Decode(&claim); err != nil {
		http.Error(w, "bad request", 400)
		return
	}

	// Verify: signer must equal solver
	if !strings.EqualFold(claim.Signer, claim.Solver) {
		http.Error(w, "signer must equal solver", 400)
		return
	}

	// Verify signature over the Claim structType.
	// 2026-10-27 (P0-1): claims used to reuse the settlement preimage with
	// discountBps smuggled into the fillTxHash slot; Claim is now its own type.
	msgHash, dErr := sv.cfg.ClaimDigest(claim.OrderID, claim.Solver, uint64(claim.FeeDiscount))
	if dErr != nil {
		http.Error(w, "cannot compute claim digest: "+dErr.Error(), 400)
		return
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(claim.Signature, "0x"))
	if err != nil || len(sig) != 65 {
		http.Error(w, "invalid signature format", 400)
		return
	}
	recovered, err := RecoverSigner(msgHash, sig)
	if err != nil || !strings.EqualFold(recovered.Hex(), claim.Signer) {
		http.Error(w, "invalid signature", 400)
		return
	}

	count := sv.validator.StoreOrderClaim(claim.OrderID, &claim)
	slog.Info("p2p: order claim received",
		"orderId", shortID(claim.OrderID),
		"solver", claim.Solver[:10]+"...",
		"feeDiscount", claim.FeeDiscount,
		"totalClaims", count,
	)
	w.WriteHeader(200)
	w.Write([]byte(`{"status":"ok"}`))
}

// broadcastClaim gossips a signed OrderClaim to all peers.
func (sv *DualPathNode) broadcastClaim(orderID, solver, sigHex string) {
	claim := OrderClaim{
		OrderID:     orderID,
		Solver:      sv.fromAddr.Hex(),
		FeeDiscount: sv.cfg.DiscountBps,
		Endpoint:    sv.solver.GetEndpoint(),
		Signer:      sv.fromAddr.Hex(),
		Signature:   sigHex,
	}
	body, _ := json.Marshal(claim)
	for _, peer := range sv.cfg.Peers {
		go func(p PeerNode) {
			url := fmt.Sprintf("%s/v1/order/claim", p.URL)
			for i := 0; i < p2pMaxRetries; i++ {
				resp, err := p2pClient.Post(url, "application/json", bytes.NewReader(body))
				if err == nil {
					resp.Body.Close()
					return
				}
				if i < p2pMaxRetries-1 {
					time.Sleep(p2pRetryBase * time.Duration(1<<i))
				}
			}
		}(peer)
	}
}
