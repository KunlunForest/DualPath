package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
)

func (s *Store) migrateObservations() error {
	_, err := s.db.Exec(`
 CREATE TABLE IF NOT EXISTS observed_blocks(chain_id INTEGER NOT NULL,height INTEGER NOT NULL,hash TEXT NOT NULL,parent_hash TEXT NOT NULL,PRIMARY KEY(chain_id,height));
 CREATE TABLE IF NOT EXISTS chain_halts(chain_id INTEGER PRIMARY KEY,reason TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS finalized_anchors(chain_id INTEGER NOT NULL,height INTEGER NOT NULL,hash TEXT NOT NULL,PRIMARY KEY(chain_id,height));
 CREATE TABLE IF NOT EXISTS event_history(chain_id INTEGER NOT NULL,contract TEXT NOT NULL,block_number INTEGER NOT NULL,block_hash TEXT NOT NULL,tx_hash TEXT NOT NULL,log_index INTEGER NOT NULL,kind TEXT NOT NULL,order_id TEXT NOT NULL,payload TEXT NOT NULL,orphan INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(chain_id,contract,block_hash,tx_hash,log_index));
 CREATE INDEX IF NOT EXISTS event_history_order ON event_history(order_id,kind,orphan);
 CREATE TABLE IF NOT EXISTS batch_windows(verifier TEXT NOT NULL,order_id TEXT NOT NULL,first_block INTEGER NOT NULL,deadline_block INTEGER NOT NULL,high_water INTEGER NOT NULL,expired INTEGER NOT NULL DEFAULT 0,head_hash TEXT NOT NULL DEFAULT '',PRIMARY KEY(verifier,order_id));
 CREATE TABLE IF NOT EXISTS batch_proposals(digest TEXT PRIMARY KEY,proposal TEXT NOT NULL,beneficiary TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS batch_shares(digest TEXT NOT NULL,signer TEXT NOT NULL,share TEXT NOT NULL,PRIMARY KEY(digest,signer));
 CREATE TABLE IF NOT EXISTS batch_assignments(verifier TEXT NOT NULL,order_id TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(verifier,order_id));
 CREATE TABLE IF NOT EXISTS signing_decisions(scope TEXT PRIMARY KEY,outcome TEXT NOT NULL,created_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS certificate_shares(epoch INTEGER NOT NULL,kind INTEGER NOT NULL,order_id TEXT NOT NULL,digest TEXT NOT NULL,signer TEXT NOT NULL,signature TEXT NOT NULL,certificate TEXT NOT NULL,received_at INTEGER NOT NULL,PRIMARY KEY(epoch,kind,order_id,digest,signer));
 `)
	return err
}

func (s *Store) HaltChain(chain uint64, reason string) error {
	_, err := s.db.Exec(`INSERT INTO chain_halts(chain_id,reason) VALUES(?,?) ON CONFLICT(chain_id) DO UPDATE SET reason=excluded.reason`, chain, reason)
	return err
}
func (s *Store) CheckChain(chain uint64) error {
	var reason string
	err := s.db.QueryRow(`SELECT reason FROM chain_halts WHERE chain_id=?`, chain).Scan(&reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("chain %d halted: %s", chain, reason)
}
func (s *Store) latestObservedBlock(chain uint64) (uint64, string, bool, error) {
	var number uint64
	var hash string
	err := s.db.QueryRow(`SELECT height,hash FROM observed_blocks WHERE chain_id=? ORDER BY height DESC LIMIT 1`, chain).Scan(&number, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	return number, hash, err == nil, err
}
func (s *Store) observedHash(chain, height uint64) (string, error) {
	var hash string
	err := s.db.QueryRow(`SELECT hash FROM observed_blocks WHERE chain_id=? AND height=?`, chain, height).Scan(&hash)
	return hash, err
}
func (s *Store) RecordFinality(chain uint64, h *types.Header) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`INSERT OR IGNORE INTO finalized_anchors(chain_id,height,hash) VALUES(?,?,?)`, chain, h.Number.Uint64(), h.Hash().Hex()); err != nil {
		return err
	}
	var previous string
	if err = tx.QueryRow(`SELECT hash FROM finalized_anchors WHERE chain_id=? AND height=?`, chain, h.Number.Uint64()).Scan(&previous); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if !strings.EqualFold(previous, h.Hash().Hex()) {
		if err := s.HaltChain(chain, "conflicting finalized anchor"); err != nil {
			return err
		}
		return s.CheckChain(chain)
	}
	return nil
}
func (s *Store) eventRef(orderID, kind string) (EventRef, error) {
	var r EventRef
	err := s.db.QueryRow(`SELECT chain_id,contract,block_number,block_hash,tx_hash,log_index FROM event_history WHERE order_id=? AND kind=? AND orphan=0 ORDER BY block_number DESC,log_index DESC LIMIT 1`, orderID, kind).Scan(&r.ChainID, &r.Contract, &r.BlockNumber, &r.BlockHash, &r.TxHash, &r.LogIndex)
	return r, err
}

// ReserveDecision must commit before a private key is used. A crash after this
// write can delay a signature but cannot authorize a conflicting decision.
func (s *Store) ReserveDecision(scope, outcome string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`INSERT OR IGNORE INTO signing_decisions(scope,outcome,created_at) VALUES(?,?,?)`, scope, outcome, time.Now().Unix()); err != nil {
		return err
	}
	var old string
	if err = tx.QueryRow(`SELECT outcome FROM signing_decisions WHERE scope=?`, scope).Scan(&old); err != nil {
		return err
	}
	if old != outcome {
		return errors.New("conflicting decision refused by persistent signing journal")
	}
	return tx.Commit()
}

type observedEvent struct {
	Log           types.Log
	Kind, OrderID string
	Order         *StoredOrder
	Lock          *StoredLock
	Fill          *StoredFill
}

// Event rows, legacy materialized state and the block checkpoint are one commit.
func (s *Store) commitObservedBlock(chain uint64, h *types.Header, events []observedEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, e := range events {
		payload, err := json.Marshal(e)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO event_history(chain_id,contract,block_number,block_hash,tx_hash,log_index,kind,order_id,payload,orphan) VALUES(?,?,?,?,?,?,?,?,?,0) ON CONFLICT(chain_id,contract,block_hash,tx_hash,log_index) DO UPDATE SET orphan=0`, chain, strings.ToLower(e.Log.Address.Hex()), e.Log.BlockNumber, e.Log.BlockHash.Hex(), e.Log.TxHash.Hex(), e.Log.Index, e.Kind, e.OrderID, string(payload))
		if err != nil {
			return err
		}
		if o := e.Order; o != nil {
			_, err = tx.Exec(`INSERT INTO orders(order_id,user_addr,token_addr,amount,fee,destination_chain,recipient,solver,status,source_tx_hash,source_block,created_at,timeout,updated_at,salt,epoch) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(order_id) DO UPDATE SET user_addr=excluded.user_addr,token_addr=excluded.token_addr,amount=excluded.amount,fee=excluded.fee,destination_chain=excluded.destination_chain,recipient=excluded.recipient,source_tx_hash=excluded.source_tx_hash,source_block=excluded.source_block,timeout=excluded.timeout,salt=excluded.salt,epoch=excluded.epoch,status=CASE WHEN orders.status='SOURCE_ORPHANED' THEN excluded.status ELSE orders.status END,updated_at=excluded.updated_at`, o.OrderID, o.User, o.Token, o.Amount, o.Fee, o.DestinationChain, o.Recipient, o.Solver, o.Status, o.SourceTxHash, o.SourceBlock, o.CreatedAt, o.Timeout, time.Now().Unix(), o.Salt, o.Epoch)
			if err != nil {
				return err
			}
		}
		if l := e.Lock; l != nil {
			_, err = tx.Exec(`INSERT OR REPLACE INTO locks(order_id,user_addr,amount,destination_chain,recipient,source_tx_hash,source_block,verified,created_at,token_addr,fee,deadline,salt,epoch) VALUES(?,?,?,?,?,?,?,0,?,?,?,?,?,?)`, l.OrderID, l.User, l.Amount, l.DestinationChain, l.Recipient, l.SourceTxHash, l.SourceBlock, l.CreatedAt, l.Token, l.Fee, l.Deadline, l.Salt, l.Epoch)
			if err != nil {
				return err
			}
		}
		if f := e.Fill; f != nil {
			_, err = tx.Exec(`INSERT OR REPLACE INTO fills(order_id,solver,token_addr,amount,recipient,source_chain_id,fill_tx_hash,fill_block,fill_tx,verified,created_at) VALUES(?,?,?,?,?,?,?,?,?,0,?)`, f.OrderID, f.Solver, f.Token, f.Amount, f.Recipient, f.SourceChainID, f.FillTxHash, f.FillBlock, f.FillTx, f.CreatedAt)
			if err != nil {
				return err
			}
		}
	}
	_, err = tx.Exec(`INSERT OR REPLACE INTO observed_blocks(chain_id,height,hash,parent_hash) VALUES(?,?,?,?)`, chain, h.Number.Uint64(), h.Hash().Hex(), h.ParentHash.Hex())
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) rollbackObserved(chain uint64, ancestor int64) error {
	// A finality violation is a persistent halt, not an ordinary reorg.
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM finalized_anchors WHERE chain_id=? AND height>?`, chain, ancestor).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		if err := s.HaltChain(chain, "reorganization crossed a recorded finalized anchor"); err != nil {
			return err
		}
		return s.CheckChain(chain)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	affected := `SELECT order_id FROM event_history WHERE chain_id=? AND block_number>? AND kind=? AND orphan=0`
	for _, q := range []struct{ sql, kind string }{
		{`UPDATE orders SET status='SOURCE_ORPHANED',signature='',error='source lock orphaned; exposure requires reconciliation' WHERE order_id IN (` + affected + `)`, "lock"},
		{`DELETE FROM locks WHERE order_id IN (` + affected + `)`, "lock"},
		{`UPDATE locks SET verified=0 WHERE order_id IN (` + affected + `)`, "fill"},
		{`UPDATE orders SET status='ASSIGNED',fill_tx_hash='',signature='',error='destination fill orphaned' WHERE status<>'SOURCE_ORPHANED' AND order_id IN (` + affected + `)`, "fill"},
		{`DELETE FROM fills WHERE order_id IN (` + affected + `)`, "fill"},
	} {
		if _, err = tx.Exec(q.sql, chain, ancestor, q.kind); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`UPDATE event_history SET orphan=1 WHERE chain_id=? AND block_number>?`, chain, ancestor); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM observed_blocks WHERE chain_id=? AND height>?`, chain, ancestor); err != nil {
		return err
	}
	return tx.Commit()
}
