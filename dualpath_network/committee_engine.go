package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"time"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum/common"
)

// termsFor rebuilds the order terms from the indexed OrderLocked event.
//
// 2026-11-23 stateless revision: the source chain no longer answers "what are the
// terms of order o", so this local record is the only copy. An order whose terms
// were never indexed cannot be certified (fail closed) 鈥?that is the price of
// removing the on-chain order record.
func (ve *ValidatorEngine) termsFor(id [32]byte) (OrderTerms, uint64, error) {
	key := common.Hash(id).Hex()
	lock, e := ve.store.GetLock(key)
	if e != nil {
		return OrderTerms{}, 0, e
	}
	if lock == nil {
		return OrderTerms{}, 0, errors.New("unknown order: no indexed lock")
	}
	if lock.Epoch == 0 || lock.Token == "" || lock.Deadline == 0 {
		return OrderTerms{}, 0, errors.New("order terms were not indexed from OrderLocked")
	}
	amount, e := parseBigDecimal("amount", lock.Amount)
	if e != nil {
		return OrderTerms{}, 0, e
	}
	fee, e := parseBigDecimal("fee", lock.Fee)
	if e != nil {
		return OrderTerms{}, 0, e
	}
	salt, e := parseBigDecimal("salt", lock.Salt)
	if e != nil {
		return OrderTerms{}, 0, e
	}
	return OrderTerms{
		User:      common.HexToAddress(lock.User),
		Salt:      salt,
		Token:     common.HexToAddress(lock.Token),
		Amount:    amount,
		Fee:       fee,
		Chain:     new(big.Int).SetUint64(lock.DestinationChain),
		Recipient: common.HexToHash(lock.Recipient),
		Deadline:  big.NewInt(lock.Deadline),
	}, lock.Epoch, nil
}

// baseStatement builds the statement skeleton plus the exact terms the caller must
// submit alongside the certificate. Only the per-certificate half (beneficiary and
// fill record) comes from the caller; the order terms always come from the store.
func (ve *ValidatorEngine) baseStatement(orderID string, kind uint8, t OrderTerms) (CertificateStatement, OrderTerms, error) {
	id := common.HexToHash(orderID)
	stored, epoch, e := ve.termsFor(id)
	if e != nil {
		return CertificateStatement{}, t, e
	}
	stored.Beneficiary, stored.FillRecordHash = t.Beneficiary, t.FillRecordHash
	commitment, e := ve.committee.commitment(ve.ctx, id, stored)
	if e != nil {
		return CertificateStatement{}, stored, e
	}
	s := newStatement(new(big.Int).SetUint64(epoch), id, commitment, kind, stored)
	source, e := ve.store.eventRef(orderID, "lock")
	if e != nil {
		return s, stored, e
	}
	s.SourceBlock = new(big.Int).SetUint64(source.BlockNumber)
	s.SourceBlockHash = common.HexToHash(source.BlockHash)
	s.SourceTxHash = common.HexToHash(source.TxHash)
	s.SourceLogIndex = new(big.Int).SetUint64(uint64(source.LogIndex))
	return s, stored, nil
}

func (ve *ValidatorEngine) authenticateShare(ctx context.Context, share CommitteeShare) (common.Hash, common.Address, error) {
	t, epoch, e := ve.termsFor(share.Statement.OrderId)
	if e != nil {
		return common.Hash{}, common.Address{}, e
	}
	t.Beneficiary, t.FillRecordHash = share.Statement.Beneficiary, share.Statement.FillRecordHash
	return ve.committee.authenticate(ctx, share, t, epoch)
}

func (ve *ValidatorEngine) signV2Assignment(orderID, solver, endpoint string) {
	s, t, e := ve.baseStatement(orderID, 1, OrderTerms{Beneficiary: common.HexToAddress(solver)})
	if e != nil {
		return
	}
	if e = ve.signV2(s, t, endpoint); e != nil {
		slog.Warn("committee assignment", "order", shortID(orderID), "error", e)
	}
}
func (ve *ValidatorEngine) signV2Settlement(cert SettlementCert) bool {
	s, t, e := ve.baseStatement(cert.OrderID, 2, OrderTerms{
		Beneficiary:    common.HexToAddress(cert.Solver),
		FillRecordHash: common.HexToHash(cert.FillTxHash),
	})
	if e != nil {
		return false
	}
	ref, e := ve.store.eventRef(cert.OrderID, "fill")
	if e != nil {
		return false
	}
	h, e := ve.destinationClients[ref.ChainID].HeaderByNumber(ve.ctx, new(big.Int).SetUint64(ref.BlockNumber))
	if e != nil {
		return false
	}
	s.DestinationBlock = new(big.Int).SetUint64(ref.BlockNumber)
	s.DestinationBlockHash = common.HexToHash(ref.BlockHash)
	s.DestinationTxHash = common.HexToHash(ref.TxHash)
	s.DestinationLogIndex = new(big.Int).SetUint64(uint64(ref.LogIndex))
	s.DestinationTimestamp = new(big.Int).SetUint64(h.Time)
	if e = ve.signV2(s, t, cert.Endpoint); e != nil {
		slog.Warn("committee settlement", "order", shortID(cert.OrderID), "error", e)
		return false
	}
	return true
}
func (ve *ValidatorEngine) validateStatement(s CertificateStatement) error {
	if e := s.validate(); e != nil {
		return e
	}
	id := common.Hash(s.OrderId).Hex()
	t, epoch, e := ve.termsFor(s.OrderId)
	if e != nil {
		return e
	}
	if epoch != s.Epoch.Uint64() {
		return errors.New("certificate epoch is not the order epoch")
	}
	if s.Amount.Cmp(t.Amount) != 0 || s.Recipient != t.Recipient || s.Chain.Cmp(t.Chain) != 0 {
		return errors.New("stale order context")
	}
	t.Beneficiary, t.FillRecordHash = s.Beneficiary, s.FillRecordHash
	commitment, e := ve.committee.commitment(ve.ctx, s.OrderId, t)
	if e != nil {
		return e
	}
	if commitment != s.OrderCommitment {
		return errors.New("order commitment mismatch")
	}
	epochPolicy, e := ve.committee.call(ve.ctx, true, "epoch", s.Epoch)
	if e != nil {
		return e
	}
	if common.Hash(epochPolicy[3].([32]byte)) != ve.committee.policy {
		return errors.New("epoch finality policy mismatch")
	}
	source, e := ve.store.eventRef(id, "lock")
	if e != nil {
		return e
	}
	if source.BlockNumber != s.SourceBlock.Uint64() || common.HexToHash(source.BlockHash) != s.SourceBlockHash || common.HexToHash(source.TxHash) != s.SourceTxHash || uint64(source.LogIndex) != s.SourceLogIndex.Uint64() {
		return errors.New("source event reference mismatch")
	}
	if e := ve.store.CheckChain(source.ChainID); e != nil {
		return e
	}
	if s.Kind == 1 {
		h, e := ve.sourceClient.HeaderByNumber(ve.ctx, s.SourceBlock)
		if e != nil {
			return e
		}
		if h.Hash() != common.Hash(s.SourceBlockHash) {
			return ErrOrphan
		}
		return verifyReceipt(ve.ctx, ve.sourceClient, source, id)
	}
	if s.Kind == 2 {
		if e := ve.checkSettlementFinality(id); e != nil {
			return e
		}
		fill, e := ve.store.GetFill(id)
		if e != nil {
			return e
		}
		ref, e := ve.store.eventRef(id, "fill")
		if e != nil {
			return e
		}
		route, e := ve.committee.route(ve.ctx, t.Chain, t.Token)
		if e != nil {
			return e
		}
		if fill == nil || common.HexToAddress(fill.Token) != route.Token || ref.ChainID != t.Chain.Uint64() || common.HexToAddress(ref.Contract) != route.Vault || s.Beneficiary != common.HexToAddress(fill.Solver) || s.FillRecordHash != common.HexToHash(fill.FillTxHash) || ref.BlockNumber != s.DestinationBlock.Uint64() || common.HexToHash(ref.BlockHash) != s.DestinationBlockHash || common.HexToHash(ref.TxHash) != s.DestinationTxHash || uint64(ref.LogIndex) != s.DestinationLogIndex.Uint64() {
			return errors.New("destination event reference mismatch")
		}
		h, e := ve.destinationClients[ref.ChainID].HeaderByNumber(ve.ctx, s.DestinationBlock)
		if e != nil {
			return e
		}
		if h.Time != s.DestinationTimestamp.Uint64() {
			return errors.New("destination timestamp mismatch")
		}
		return nil
	}
	expected, expectedTerms, e := ve.refundStatement(id)
	if e != nil {
		return e
	}
	if expectedTerms.Beneficiary != t.Beneficiary {
		return errors.New("refund beneficiary mismatch")
	}
	a, _ := json.Marshal(expected)
	b, _ := json.Marshal(s)
	if !bytes.Equal(a, b) {
		return errors.New("refund cutoff/evidence mismatch")
	}
	return nil
}
func (ve *ValidatorEngine) signV2(s CertificateStatement, t OrderTerms, endpoint string) error {
	member, e := ve.committee.call(ve.ctx, true, "indexPlusOne", s.Epoch, ve.fromAddr)
	if e != nil {
		return e
	}
	index := member[0].(*big.Int)
	if index.Sign() == 0 || s.Kind != 3 && s.Beneficiary == ve.fromAddr {
		return nil
	}
	if e := ve.validateStatement(s); e != nil {
		return e
	}
	digest, e := ve.committee.digest(ve.ctx, s, t)
	if e != nil {
		return e
	}
	slot := 2
	if s.Kind == 1 {
		slot = 1
	}
	scope := fmt.Sprintf("%s:%d:%s:%d", ve.cfg.Contracts.Verifier, s.Epoch.Uint64(), common.Hash(s.OrderId).Hex(), slot)
	if e := ve.store.ReserveDecision(scope, s.outcome().Hex()); e != nil {
		return e
	}
	var signature []byte
	if ve.committee.scheme == 1 {
		signature, e = bls.Sign(ve.committee.ikm, digest[:])
	} else {
		signature, e = signDigest(ve.privateKey, digest)
	}
	if e != nil {
		return e
	}
	share := CommitteeShare{Statement: s, Scheme: ve.committee.scheme, Index: index.Uint64() - 1, Signature: "0x" + hex.EncodeToString(signature), Endpoint: endpoint}
	if _, _, e = ve.authenticateShare(ve.ctx, share); e != nil {
		return e
	}
	if e = ve.store.saveShare(digest, ve.fromAddr, share); e != nil {
		return e
	}
	ve.broadcastCommitteeShare(share)
	return nil
}

func (ve *ValidatorEngine) broadcastCommitteeShare(share CommitteeShare) {
	raw, e := json.Marshal(share)
	if e != nil {
		return
	}
	for _, peer := range ve.cfg.Peers {
		go func(url string) {
			resp, e := p2pClient.Post(url+"/v2/certificate/share", "application/json", bytes.NewReader(raw))
			if e == nil {
				resp.Body.Close()
			}
		}(strings.TrimRight(peer.URL, "/"))
	}
}

// The deterministic cutoff is the first finalized block whose timestamp is
// greater than the destination fill deadline. Nodes at different head heights
// therefore sign the same absence statement.
func (ve *ValidatorEngine) refundStatement(orderID string) (CertificateStatement, OrderTerms, error) {
	id := common.HexToHash(orderID)
	t, _, e := ve.termsFor(id)
	if e != nil {
		return CertificateStatement{}, t, e
	}
	t.Beneficiary = t.User
	s, t, e := ve.baseStatement(orderID, 3, t)
	if e != nil {
		return s, t, e
	}
	chain, ok := ve.cfg.chainConfig(t.Chain.Uint64())
	if !ok {
		return s, t, errors.New("unknown refund chain")
	}
	client := ve.destinationClients[chain.ChainID]
	for _, cid := range []uint64{ve.cfg.SourceChain.ChainID, chain.ChainID} {
		if e := ve.store.CheckChain(cid); e != nil {
			return s, t, e
		}
	}
	source, e := ve.store.eventRef(orderID, "lock")
	if e != nil {
		return s, t, e
	}
	anchor, e := checkEventFinality(ve.ctx, ve.sourceClient, ve.cfg.SourceChain.Finality, source)
	if e != nil {
		return s, t, e
	}
	if e = verifyReceipt(ve.ctx, ve.sourceClient, source, orderID); e != nil {
		return s, t, e
	}
	head, e := finalityHead(ve.ctx, client, chain.Finality)
	if e != nil {
		return s, t, e
	}
	if head.Time <= t.Deadline.Uint64() {
		return s, t, ErrNotFinal
	}
	low, high := uint64(0), head.Number.Uint64()
	for low < high {
		mid := low + (high-low)/2
		h, e := client.HeaderByNumber(ve.ctx, new(big.Int).SetUint64(mid))
		if e != nil {
			return s, t, e
		}
		if h.Time > t.Deadline.Uint64() {
			high = mid
		} else {
			low = mid + 1
		}
	}
	cutoff, e := client.HeaderByNumber(ve.ctx, new(big.Int).SetUint64(low))
	if e != nil {
		return s, t, e
	}
	indexed, e := ve.store.observedHash(chain.ChainID, low)
	if e != nil || !strings.EqualFold(indexed, cutoff.Hash().Hex()) {
		return s, t, errors.New("destination observer has not completed the refund cutoff")
	}
	route, e := ve.committee.route(ve.ctx, t.Chain, t.Token)
	if e != nil {
		return s, t, e
	}
	rows, e := ve.store.db.Query(`SELECT payload FROM event_history WHERE order_id=? AND kind='fill' AND chain_id=? AND contract=? AND block_number<=? AND orphan=0`, orderID, chain.ChainID, strings.ToLower(route.Vault.Hex()), low)
	if e != nil {
		return s, t, e
	}
	var events []observedEvent
	for rows.Next() {
		var raw string
		if e := rows.Scan(&raw); e != nil {
			rows.Close()
			return s, t, e
		}
		var event observedEvent
		if e := json.Unmarshal([]byte(raw), &event); e != nil {
			rows.Close()
			return s, t, e
		}
		events = append(events, event)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return s, t, e
	}
	for _, event := range events {
		f := event.Fill
		if f == nil {
			continue
		}
		if f.Amount == t.Amount.String() && f.SourceChainID == ve.cfg.SourceChain.ChainID && common.HexToAddress(f.Token) == route.Token && common.BytesToHash(common.HexToAddress(f.Recipient).Bytes()) == t.Recipient {
			h, e := client.HeaderByNumber(ve.ctx, new(big.Int).SetUint64(event.Log.BlockNumber))
			if e != nil {
				return s, t, e
			}
			if h.Time <= t.Deadline.Uint64() {
				return s, t, errors.New("valid destination fill exists; refund forbidden")
			}
		}
	}
	if e := validateRecordedFinality(ve.ctx, ve.store, ve.sourceClient, ve.cfg.SourceChain.ChainID); e != nil {
		return s, t, e
	}
	if e := validateRecordedFinality(ve.ctx, ve.store, client, chain.ChainID); e != nil {
		return s, t, e
	}
	sp, _ := ve.cfg.SourceChain.Finality.normalized()
	dp, _ := chain.Finality.normalized()
	if sp.Mode == "finalized" {
		if e := ve.store.RecordFinality(ve.cfg.SourceChain.ChainID, anchor); e != nil {
			return s, t, e
		}
	}
	if dp.Mode == "finalized" {
		if e := ve.store.RecordFinality(chain.ChainID, cutoff); e != nil {
			return s, t, e
		}
	}
	s.DestinationBlock = new(big.Int).SetUint64(low)
	s.DestinationBlockHash = cutoff.Hash()
	s.DestinationTimestamp = new(big.Int).SetUint64(cutoff.Time)
	return s, t, nil
}

func (ve *ValidatorEngine) committeeLoop() {
	defer ve.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastSent := map[string]time.Time{}
	lastReplay := map[string]time.Time{}
	for {
		select {
		case <-ve.ctx.Done():
			return
		case <-ticker.C:
		}
		locks, e := ve.store.GetPendingLocks()
		if e != nil {
			slog.Error("load refund candidates", "error", e)
			continue
		}
		for _, lock := range locks {
			// No per-order record exists to poll: the deadline is the one the lock
			// event published.
			if lock.Deadline == 0 || time.Now().Unix() <= lock.Deadline {
				continue
			}
			s, terms, e := ve.refundStatement(lock.OrderID)
			if e == nil {
				if e = ve.signV2(s, terms, ""); e != nil {
					slog.Debug("refund certificate deferred", "error", e)
				}
			}
		}
		groups, e := ve.store.certificateGroups()
		if e != nil {
			slog.Error("read certificate journal", "error", e)
			continue
		}
		for digest, shares := range groups {
			// Replay the exact persisted share after restart or a lost peer message.
			// Never re-sign a different outcome merely to repair delivery.
			if time.Since(lastReplay[digest]) >= 30*time.Second {
				if e := ve.validateStatement(shares[0].Statement); e == nil {
					for _, share := range shares {
						_, who, err := ve.authenticateShare(ve.ctx, share)
						if err == nil && who == ve.fromAddr {
							ve.broadcastCommitteeShare(share)
							break
						}
					}
				}
				lastReplay[digest] = time.Now()
			}
			if time.Since(lastSent[digest]) < 5*time.Second {
				continue
			}
			s := shares[0].Statement
			epoch, e := ve.committee.call(ve.ctx, true, "epoch", s.Epoch)
			if e != nil {
				continue
			}
			need := epoch[1].(*big.Int).Uint64()
			if s.Kind == 2 {
				need++
			}
			if uint64(len(shares)) < need {
				continue
			}
			if e := ve.validateStatement(s); e != nil {
				continue
			}
			proof, e := ve.committee.aggregate(shares)
			if e != nil {
				continue
			}
			encoded, e := ve.committee.proofBytes(proof)
			if e != nil {
				continue
			}
			proofHex := "0x" + hex.EncodeToString(encoded)
			id := common.Hash(s.OrderId).Hex()
			switch s.Kind {
			case 1:
				// Stateless V2 records no on-chain election: the assignment
				// certificate only has to reach the winner so it starts filling.
				if s.Beneficiary == ve.fromAddr && ve.onSolverAssigned != nil {
					ve.onSolverAssigned(id)
				}
			case 2:
				if s.Beneficiary == ve.fromAddr && ve.onSettlementProofReady != nil {
					ve.onSettlementProofReady(id, proofHex)
				} else {
					endpoint, e := ve.solverRegistry.GetSolverEndpoint(s.Beneficiary)
					if e == nil && endpoint != "" {
						ve.pushSettlementProofToSolver(id, s.Beneficiary.Hex(), endpoint, proofHex)
					}
				}
			case 3: // Available through GET /v2/certificate/proof for the authorized owner.
			}
			lastSent[digest] = time.Now()
		}
	}
}

func (sv *DualPathNode) handleCommitteeShare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if sv.validator.committee == nil {
		http.Error(w, "V2 disabled", 404)
		return
	}
	var share CommitteeShare
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&share); e != nil {
		http.Error(w, "invalid share", 400)
		return
	}
	digest, who, e := sv.validator.authenticateShare(r.Context(), share)
	if e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	if e = sv.store.saveShare(digest, who, share); e != nil {
		http.Error(w, "cannot persist evidence", 503)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
func (sv *DualPathNode) handleCommitteeProof(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	if sv.validator.committee == nil {
		http.Error(w, "V2 disabled", 404)
		return
	}
	id := r.URL.Query().Get("orderId")
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = "3"
	}
	groups, e := sv.store.certificateGroups()
	if e != nil {
		http.Error(w, "journal unavailable", 503)
		return
	}
	for _, shares := range groups {
		s := shares[0].Statement
		if !strings.EqualFold(common.Hash(s.OrderId).Hex(), id) || fmt.Sprint(s.Kind) != kind {
			continue
		}
		proof, e := sv.validator.committee.aggregate(shares)
		if e != nil {
			continue
		}
		epoch, e := sv.validator.committee.call(r.Context(), true, "epoch", s.Epoch)
		if e != nil {
			continue
		}
		need := epoch[1].(*big.Int).Uint64()
		if s.Kind == 2 {
			need++
		}
		if uint64(len(shares)) < need {
			continue
		}
		if e = sv.validator.validateStatement(s); e != nil {
			continue
		}
		encoded, e := sv.validator.committee.proofBytes(proof)
		if e != nil {
			continue
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"orderId": id, "kind": s.Kind, "proof": "0x" + hex.EncodeToString(encoded), "signerBitmap": "0x" + proof.SignerBitmap.Text(16)})
		return
	}
	http.Error(w, "certificate not ready", http.StatusNotFound)
}
