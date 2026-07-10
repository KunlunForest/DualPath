package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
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
	mux.HandleFunc("/v1/order/claim", sv.handleOrderClaim)
	mux.HandleFunc("/v1/assignment/signature", sv.handleAssignmentSignature)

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
	chainIDHex := fmt.Sprintf("0x%064x", wc.ChainID)
	msgHash := ComputeSettlementMessageHash(wc.OrderID, wc.Winner, chainIDHex)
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

func (sv *DualPathNode) handleAssignmentSignature(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var assignment SolverAssignment
	if err := json.NewDecoder(r.Body).Decode(&assignment); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	chainIDHex := fmt.Sprintf("0x%064x", assignment.ChainID)
	msgHash := ComputeSettlementMessageHash(assignment.OrderID, assignment.Solver, chainIDHex)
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
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var msg SettlementSigMessage
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	// Verify signature
	msgHash := ComputeSettlementMessageHash(msg.OrderID, msg.Solver, msg.FillTxHash)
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

	// Verify signature: ECDSA over (orderId, solver, feeDiscount)
	discountHex := fmt.Sprintf("0x%016x", claim.FeeDiscount)
	msgHash := ComputeSettlementMessageHash(claim.OrderID, claim.Solver, discountHex)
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

