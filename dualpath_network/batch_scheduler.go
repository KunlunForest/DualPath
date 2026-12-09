package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

func (ve *ValidatorEngine) settlementStatement(id string) (CertificateStatement, OrderTerms, error) {
	fill, e := ve.store.GetFill(id)
	if e != nil {
		return CertificateStatement{}, OrderTerms{}, e
	}
	if fill == nil {
		return CertificateStatement{}, OrderTerms{}, errors.New("missing fill")
	}
	s, t, e := ve.baseStatement(id, 2, OrderTerms{Beneficiary: common.HexToAddress(fill.Solver), FillRecordHash: common.HexToHash(fill.FillTxHash)})
	if e != nil {
		return s, t, e
	}
	ref, e := ve.store.eventRef(id, "fill")
	if e != nil {
		return s, t, e
	}
	client := ve.destinationClients[ref.ChainID]
	if client == nil {
		return s, t, errors.New("unknown fill chain")
	}
	h, e := client.HeaderByNumber(ve.ctx, new(big.Int).SetUint64(ref.BlockNumber))
	if e != nil {
		return s, t, e
	}
	s.DestinationBlock, s.DestinationLogIndex = new(big.Int).SetUint64(ref.BlockNumber), new(big.Int).SetUint64(uint64(ref.LogIndex))
	s.DestinationBlockHash, s.DestinationTxHash = common.HexToHash(ref.BlockHash), common.HexToHash(ref.TxHash)
	s.DestinationTimestamp = new(big.Int).SetUint64(h.Time)
	return s, t, ve.validateStatement(s)
}

// Real V2 ABI/contract verification replaces the legacy bytes/65 heuristic.
// Receipt waits never run in a validator callback or an HTTP proof handler.
func (se *SolverEngine) acceptV2Proof(id, encoded string) error {
	if se.validator == nil || se.validator.committee == nil {
		return errors.New("committee client unavailable")
	}
	order, e := se.store.GetOrder(id)
	if e != nil {
		return e
	}
	if order == nil {
		return errors.New("unknown settlement order")
	}
	if order.Status == StatusSettled || order.Status == StatusSettleIncluded {
		return nil
	}
	raw, e := hex.DecodeString(strings.TrimPrefix(encoded, "0x"))
	if e != nil {
		return e
	}
	c := se.validator.committee
	p, e := c.decodeProof(raw)
	if e != nil {
		return e
	}
	if p.Statement.Kind != 2 || p.Statement.OrderId != common.HexToHash(id) || p.Statement.Beneficiary != se.fromAddr {
		return errors.New("settlement proof is not for this order/solver")
	}
	if e = se.validator.validateStatement(p.Statement); e != nil {
		return e
	}
	terms, epoch, e := se.validator.termsFor(p.Statement.OrderId)
	if e != nil {
		return e
	}
	if p.Statement.Epoch.Uint64() != epoch {
		return errors.New("wrong order epoch")
	}
	terms.Beneficiary, terms.FillRecordHash = p.Statement.Beneficiary, p.Statement.FillRecordHash
	if _, e = c.call(se.ctx, false, "verifySettlement", p.Statement.OrderId, terms, raw); e != nil {
		return e
	}
	// Conditional update cannot overwrite a batch/single broadcast in flight.
	_, e = se.store.db.Exec(`UPDATE orders SET signature=?,status=?,solver=?,fill_tx_hash=?,updated_at=? WHERE order_id=? AND status NOT IN (?,?,?)`,
		encoded, StatusAwaitingSig, se.fromAddr.Hex(), common.Hash(p.Statement.FillRecordHash).Hex(), time.Now().Unix(), id, StatusSettling, StatusSettleIncluded, StatusSettled)
	if e != nil {
		return e
	}
	se.wakeSettlement()
	return nil
}

func (se *SolverEngine) wakeSettlement() {
	select {
	case se.settlementWake <- struct{}{}:
	default:
	}
}

func (se *SolverEngine) stopSettlement() {
	se.settlementMu.Lock()
	se.settlementClosing = true
	se.settlementMu.Unlock()
	se.settlementWG.Wait()
}

func (se *SolverEngine) settlementLoop() {
	defer se.settlementWG.Done()
	// New-head subscription makes the deadline react to block progress, while a
	// timer also admits orders/proofs that become ready within the same block.
	heads, stop := headEvents(se.ctx, se.sourceClient, time.Second)
	defer stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.ctx.Done():
			return
		case <-ticker.C:
		case <-se.settlementWake:
		case _, ok := <-heads:
			if !ok {
				heads = nil
			}
		}
		if e := se.settlementStep(); e != nil {
			slog.Debug("settlement scheduling deferred", "error", e)
		}
	}
}

type readySettlement struct {
	order     *StoredOrder
	statement CertificateStatement
	terms     OrderTerms
	window    BatchWindow
}

func (se *SolverEngine) settlementStep() error {
	if se.validator == nil || se.validator.committee == nil {
		return nil
	}
	options, e := se.cfg.batchOptions()
	if e != nil {
		return e
	}
	head, e := se.sourceClient.HeaderByNumber(se.ctx, nil)
	if e != nil {
		return e
	}
	if e = validateRecordedFinality(se.ctx, se.store, se.sourceClient, se.cfg.SourceChain.ChainID); e != nil {
		return e
	}
	proposals, e := se.store.activeBatchProposals(se.cfg.Contracts.Verifier)
	if e != nil {
		return e
	}
	orders, e := se.store.FindOrdersByStatus([]string{StatusFilled, StatusAwaitingSig, StatusSettling})
	if e != nil {
		return e
	}
	ready := make(map[string]readySettlement)
	for _, order := range orders {
		if se.isSettlementInFlight(order.OrderID) {
			continue
		}
		// Do not create eligibility from a received signature alone. Rebuild the
		// statement from canonical indexed events and check both finality rules.
		s, t, err := se.validator.settlementStatement(order.OrderID)
		if err != nil || s.Beneficiary != se.fromAddr {
			continue
		}
		spent, err := se.orderBook.IsSpent(s.OrderId)
		if err != nil || spent {
			continue
		}
		if order.SettleTxHash != "" {
			pending, err := se.recoverSettlementBroadcast(order)
			if err != nil || pending {
				continue
			}
		}
		order.Solver, order.FillTxHash = se.fromAddr.Hex(), common.Hash(s.FillRecordHash).Hex()
		if options.Disabled {
			if order.Signature != "" {
				se.submitSingleAsync(order)
			}
			continue
		}
		window, err := se.store.batchWindow(se.cfg.Contracts.Verifier, order.OrderID, head.Number.Uint64(), options.MaxWaitBlocks, head.Hash().Hex())
		if err != nil {
			return err
		}
		ready[order.OrderID] = readySettlement{order, s, t, window}
	}
	if options.Disabled || len(ready) == 0 {
		return nil
	}
	// Refresh after validation/RPC work; a source head jump must not allocate an
	// additional three-block window or start another root-signing round.
	head, e = se.sourceClient.HeaderByNumber(se.ctx, nil)
	if e != nil {
		return e
	}
	for id, r := range ready {
		r.window, e = se.store.batchWindow(se.cfg.Contracts.Verifier, id, head.Number.Uint64(), options.MaxWaitBlocks, head.Hash().Hex())
		if e != nil {
			return e
		}
		ready[id] = r
	}

	assigned := make(map[string]bool)
	for digest, p := range proposals {
		active := p.Header.Beneficiary == se.fromAddr
		for _, s := range p.Statements {
			id := common.Hash(s.OrderId).Hex()
			if _, exists := ready[id]; !exists {
				active = false
			}
			assigned[id] = true
		}
		if !active {
			// One leaf lost a race, expired or became noncanonical: immediately
			// release the other leaves to their single-order fallback.
			for _, s := range p.Statements {
				id := common.Hash(s.OrderId).Hex()
				if r, ok := ready[id]; ok {
					if e := se.store.expireBatchWindow(se.cfg.Contracts.Verifier, id); e != nil {
						return e
					}
					if r.order.Signature != "" {
						se.submitSingleAsync(r.order)
					}
					delete(ready, id)
				}
			}
			continue
		}
		shares, e := se.store.batchShares(common.HexToHash(digest))
		if e != nil {
			return e
		}
		epoch, e := se.validator.committee.call(se.ctx, true, "epoch", p.Header.Epoch)
		if e != nil {
			continue
		}
		if uint64(len(shares)) >= epoch[1].(*big.Int).Uint64()+1 {
			proof, e := aggregateBatch(shares)
			if e == nil {
				se.submitBatchAsync(p, proof)
			}
		} else {
			expired := false
			for _, s := range p.Statements {
				if ready[common.Hash(s.OrderId).Hex()].window.Expired {
					expired = true
				}
			}
			if expired {
				for _, s := range p.Statements {
					id := common.Hash(s.OrderId).Hex()
					if e := se.store.expireBatchWindow(se.cfg.Contracts.Verifier, id); e != nil {
						return e
					}
					r := ready[id]
					r.window.Expired = true
					ready[id] = r
				}
			} else {
				se.requestBatchShares(common.HexToHash(digest), p)
			}
		}
	}
	for _, r := range ready {
		if r.window.Expired && r.order.Signature != "" {
			se.submitSingleAsync(r.order)
		}
	}
	groups := make(map[string][]readySettlement)
	for id, r := range ready {
		if r.window.Expired || assigned[id] || se.isSettlementInFlight(id) {
			continue
		}
		groups[r.statement.Epoch.String()] = append(groups[r.statement.Epoch.String()], r)
	}
	for _, group := range groups {
		// Earliest deadlines get first access to limited batch slots. The root
		// itself uses canonical order-id ordering, independent of arrival order.
		sort.Slice(group, func(i, j int) bool {
			if group[i].window.Deadline != group[j].window.Deadline {
				return group[i].window.Deadline < group[j].window.Deadline
			}
			return group[i].order.OrderID < group[j].order.OrderID
		})
		for len(group) >= 2 {
			count := min(len(group), options.MaxOrders)
			chunk := append([]readySettlement(nil), group[:count]...)
			group = group[count:]
			sort.Slice(chunk, func(i, j int) bool {
				return bytes.Compare(chunk[i].statement.OrderId[:], chunk[j].statement.OrderId[:]) < 0
			})
			p := BatchProposal{Header: BatchHeader{Epoch: chunk[0].statement.Epoch, Beneficiary: se.fromAddr, Count: big.NewInt(int64(count))}}
			var leaves [][32]byte
			for _, r := range chunk {
				digest, err := se.validator.committee.digest(se.ctx, r.statement, r.terms)
				if err != nil {
					return err
				}
				p.Statements = append(p.Statements, r.statement)
				leaves = append(leaves, batchLeaf(digest))
			}
			p.Header.Root, e = batchRoot(leaves)
			if e != nil {
				return e
			}
			digest, e := se.validator.committee.batchDigest(se.ctx, p.Header)
			if e != nil {
				return e
			}
			if e = se.store.activateBatchProposal(se.cfg.Contracts.Verifier, digest, p); e != nil {
				return e
			}
			se.requestBatchShares(digest, p)
		}
	}
	return nil
}

func (se *SolverEngine) isSettlementInFlight(id string) bool {
	se.settlementMu.Lock()
	defer se.settlementMu.Unlock()
	return se.settlementInFlight[id]
}
func (se *SolverEngine) claimSettlement(ids []string) bool {
	se.settlementMu.Lock()
	defer se.settlementMu.Unlock()
	if se.settlementClosing {
		return false
	}
	for _, id := range ids {
		if se.settlementInFlight[id] {
			return false
		}
	}
	if se.settlementInFlight == nil {
		se.settlementInFlight = make(map[string]bool)
	}
	for _, id := range ids {
		se.settlementInFlight[id] = true
	}
	se.settlementWG.Add(1)
	return true
}
func (se *SolverEngine) releaseSettlement(ids []string) {
	defer se.settlementWG.Done()
	se.settlementMu.Lock()
	defer se.settlementMu.Unlock()
	for _, id := range ids {
		delete(se.settlementInFlight, id)
	}
}

func (se *SolverEngine) submitSingleAsync(order *StoredOrder) {
	ids := []string{order.OrderID}
	if !se.claimSettlement(ids) {
		return
	}
	go func() {
		defer se.releaseSettlement(ids)
		raw, e := hex.DecodeString(strings.TrimPrefix(order.Signature, "0x"))
		if e != nil {
			return
		}
		p, e := se.validator.committee.decodeProof(raw)
		if e != nil || se.validator.validateStatement(p.Statement) != nil {
			return
		}
		se.settleStateless(order, raw)
	}()
}

func (se *SolverEngine) submitBatchAsync(p BatchProposal, proof BatchProof) {
	ids := make([]string, len(p.Statements))
	for i, s := range p.Statements {
		ids[i] = common.Hash(s.OrderId).Hex()
	}
	if !se.claimSettlement(ids) {
		return
	}
	go func() {
		defer se.releaseSettlement(ids)
		e := se.submitBatch(p, proof, ids)
		if e != nil {
			for _, id := range ids {
				_ = se.store.expireBatchWindow(se.cfg.Contracts.Verifier, id)
			}
			slog.Warn("batch failed; individual fallback without new wait", "root", common.Hash(p.Header.Root).Hex(), "error", e)
		}
		se.wakeSettlement()
	}()
}

func (se *SolverEngine) submitBatch(p BatchProposal, proof BatchProof, ids []string) error {
	terms, _, e := se.validator.batchTerms(se.ctx, p, true)
	if e != nil {
		return e
	}
	// Deadline is a collection policy, NOT a certificate expiry. An already
	// complete root can be broadcast at the deadline without further waiting.
	head, e := se.sourceClient.HeaderByNumber(se.ctx, nil)
	if e != nil {
		return e
	}
	options, e := se.cfg.batchOptions()
	if e != nil {
		return e
	}
	for _, id := range ids {
		if _, err := se.store.batchWindow(se.cfg.Contracts.Verifier, id, head.Number.Uint64(), options.MaxWaitBlocks, head.Hash().Hex()); err != nil {
			return err
		}
		// The quorum certificate is already available. Broadcasting it at the
		// deadline adds no collection delay; do not request any new signatures.
	}
	data, e := se.orderBook.ABI().Pack("settleBatch", p.Statements, terms, proof)
	if e != nil {
		return e
	}
	to := se.orderBook.Address()
	if _, e = se.sourceClient.CallContract(se.ctx, ethereum.CallMsg{From: se.fromAddr, To: &to, Data: data}, nil); e != nil {
		return e
	}
	opts, e := bind.NewKeyedTransactorWithChainID(se.privateKey, new(big.Int).SetUint64(se.cfg.SourceChain.ChainID))
	if e != nil {
		return e
	}
	opts.Context = se.ctx
	// Only serialize nonce selection and broadcast, never the receipt wait.
	se.sourceSettlementTxMu.Lock()
	tx, e := se.orderBook.sendTx(opts, data)
	se.sourceSettlementTxMu.Unlock()
	if e != nil {
		return e
	}
	if e = se.store.recordSettlementBroadcast(ids, tx.Hash()); e != nil {
		return e
	}
	slog.Info("batch settlement submitted", "orders", len(ids), "tx", tx.Hash().Hex(), "sourceHead", head.Number.Uint64())
	receipt, e := se.orderBook.WaitForReceipt(se.ctx, tx.Hash())
	if e != nil {
		return e
	} // Keep the broadcast hash for restart/reconciliation.
	if receipt.Status != types.ReceiptStatusSuccessful {
		for _, id := range ids {
			_ = se.store.UpdateStatus(id, StatusFilled, map[string]interface{}{"settleTxHash": "", "error": "batch reverted"})
		}
		return errors.New("batch transaction reverted")
	}
	for _, id := range ids {
		if e = se.store.UpdateStatus(id, StatusSettleIncluded, map[string]interface{}{"settleTxHash": tx.Hash().Hex(), "settledAt": time.Now().Unix()}); e != nil {
			return e
		}
	}
	return nil
}

func (se *SolverEngine) recoverSettlementBroadcast(o *StoredOrder) (bool, error) {
	hash := common.HexToHash(o.SettleTxHash)
	receipt, e := se.sourceClient.TransactionReceipt(se.ctx, hash)
	if e == nil && receipt != nil {
		h, err := se.sourceClient.HeaderByNumber(se.ctx, receipt.BlockNumber)
		if err != nil {
			return true, err
		}
		if h.Hash() == receipt.BlockHash {
			if receipt.Status == types.ReceiptStatusSuccessful {
				return true, se.store.UpdateStatus(o.OrderID, StatusSettleIncluded, map[string]interface{}{"settleTxHash": hash.Hex()})
			}
			return false, se.store.UpdateStatus(o.OrderID, StatusFilled, map[string]interface{}{"settleTxHash": "", "error": "settlement reverted"})
		}
	}
	_, pending, err := se.sourceClient.TransactionByHash(se.ctx, hash)
	if err == nil && pending {
		return true, nil
	}
	if err != nil && !errors.Is(err, ethereum.NotFound) {
		return true, err
	}
	// Removed/dropped reimbursement: preserve the destination payment and retry
	// the source claim. The original batching deadline is still retained.
	return false, se.store.UpdateStatus(o.OrderID, StatusFilled, map[string]interface{}{"settleTxHash": ""})
}

func (se *SolverEngine) requestBatchShares(digest common.Hash, proposal BatchProposal) {
	key := digest.Hex()
	se.settlementMu.Lock()
	if se.batchRequests == nil {
		se.batchRequests = make(map[string]bool)
	}
	if se.settlementClosing || se.batchRequests[key] {
		se.settlementMu.Unlock()
		return
	}
	se.batchRequests[key] = true
	se.settlementWG.Add(1)
	se.settlementMu.Unlock()
	go func() {
		defer se.settlementWG.Done()
		defer func() {
			se.settlementMu.Lock()
			delete(se.batchRequests, key)
			se.settlementMu.Unlock()
			se.wakeSettlement()
		}()
		raw, e := json.Marshal(proposal)
		if e != nil {
			return
		}
		var wg sync.WaitGroup
		for _, peer := range se.cfg.Peers {
			wg.Add(1)
			go func(url string) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(se.ctx, 3*time.Second)
				defer cancel()
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(url, "/")+"/v2/batch/sign", bytes.NewReader(raw))
				if err != nil {
					return
				}
				request.Header.Set("Content-Type", "application/json")
				response, err := p2pClient.Do(request)
				if err != nil {
					return
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusOK {
					return
				}
				var share BatchShare
				if json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&share) != nil || !sameBatch(share.Header, proposal.Header) {
					return
				}
				got, who, err := se.validator.committee.authenticateBatch(ctx, share)
				if err != nil || got != digest {
					return
				}
				if err = se.store.saveBatchShare(got, who, share); err != nil {
					slog.Warn("cannot persist batch share", "error", err)
				}
			}(peer.URL)
		}
		wg.Wait()
	}()
}

func (sv *DualPathNode) handleBatchSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var p BatchProposal
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&p); e != nil {
		http.Error(w, "invalid batch proposal", 400)
		return
	}
	if sv.validator == nil || sv.validator.committee == nil {
		http.Error(w, "committee unavailable", 503)
		return
	}
	share, e := sv.validator.signBatch(r.Context(), p)
	if e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(share)
}

func (s *Store) activateBatchProposal(verifier string, digest common.Hash, p BatchProposal) error {
	raw, e := json.Marshal(p)
	if e != nil {
		return e
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec(`INSERT OR IGNORE INTO batch_proposals(digest,proposal,beneficiary) VALUES(?,?,?)`, digest.Hex(), string(raw), strings.ToLower(p.Header.Beneficiary.Hex())); e != nil {
		return e
	}
	for _, statement := range p.Statements {
		id := common.Hash(statement.OrderId).Hex()
		if _, e = tx.Exec(`INSERT OR IGNORE INTO batch_assignments(verifier,order_id,digest) VALUES(?,?,?)`, verifier, id, digest.Hex()); e != nil {
			return e
		}
		var old string
		if e = tx.QueryRow(`SELECT digest FROM batch_assignments WHERE verifier=? AND order_id=?`, verifier, id).Scan(&old); e != nil {
			return e
		}
		if old != digest.Hex() {
			return errors.New("order already assigned to a batch; do not restart window")
		}
	}
	return tx.Commit()
}
func (s *Store) activeBatchProposals(verifier string) (map[string]BatchProposal, error) {
	rows, e := s.db.Query(`SELECT DISTINCT p.digest,p.proposal FROM batch_proposals p JOIN batch_assignments a ON a.digest=p.digest JOIN batch_windows w ON w.verifier=a.verifier AND w.order_id=a.order_id WHERE a.verifier=? AND w.expired=0`, verifier)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make(map[string]BatchProposal)
	for rows.Next() {
		var digest, raw string
		if e = rows.Scan(&digest, &raw); e != nil {
			return nil, e
		}
		var p BatchProposal
		if e = json.Unmarshal([]byte(raw), &p); e != nil {
			return nil, e
		}
		out[digest] = p
	}
	return out, rows.Err()
}
func (s *Store) recordSettlementBroadcast(ids []string, hash common.Hash) error {
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	for _, id := range ids {
		// A subsequent source reorg retries without allocating another window;
		// retain all root/share evidence but remove this root from active scans.
		if _, e = tx.Exec(`UPDATE batch_windows SET expired=1 WHERE order_id=?`, id); e != nil {
			return e
		}
		if _, e = tx.Exec(`UPDATE orders SET settle_tx_hash=?,status=?,updated_at=? WHERE order_id=? AND status NOT IN (?,?)`, hash.Hex(), StatusSettling, time.Now().Unix(), id, StatusSettleIncluded, StatusSettled); e != nil {
			return e
		}
	}
	return tx.Commit()
}
