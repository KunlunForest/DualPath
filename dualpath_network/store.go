package main

import (
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store is the unified SQLite store for both solver and validator data.
type Store struct {
	db *sql.DB
}

func InitStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	db.SetMaxOpenConns(1) // SQLite 单写
	db.SetMaxIdleConns(1)

	schema := `
	-- Solver-side: order lifecycle tracking
	CREATE TABLE IF NOT EXISTS orders (
		order_id       TEXT PRIMARY KEY,
		user_addr      TEXT NOT NULL,
		token_addr     TEXT NOT NULL,
		amount         TEXT NOT NULL,
		fee            TEXT NOT NULL,
		destination_chain   INTEGER NOT NULL,
		recipient      TEXT NOT NULL,
		solver         TEXT NOT NULL DEFAULT '',
		status         TEXT NOT NULL DEFAULT 'PENDING',
		source_tx_hash TEXT NOT NULL,
		source_block   INTEGER NOT NULL,
		fill_tx_hash   TEXT DEFAULT '',
		settle_tx_hash TEXT DEFAULT '',
		signature      TEXT DEFAULT '',
		created_at     INTEGER NOT NULL,
		filled_at      INTEGER DEFAULT 0,
		settled_at     INTEGER DEFAULT 0,
		timeout        INTEGER NOT NULL,
		salt           TEXT NOT NULL DEFAULT '0',
		epoch          INTEGER NOT NULL DEFAULT 0,
		retry_count    INTEGER NOT NULL DEFAULT 0,
		error          TEXT DEFAULT '',
		updated_at     INTEGER NOT NULL
	);

	-- Validator-side: source chain lock events
	CREATE TABLE IF NOT EXISTS locks (
		order_id       TEXT PRIMARY KEY,
		user_addr      TEXT NOT NULL,
		amount         TEXT NOT NULL,
		destination_chain   INTEGER NOT NULL,
		recipient      TEXT NOT NULL,
		source_tx_hash TEXT NOT NULL,
		source_block   INTEGER NOT NULL,
		verified       INTEGER NOT NULL DEFAULT 0,
		created_at     INTEGER NOT NULL,
		token_addr     TEXT NOT NULL DEFAULT '',
		fee            TEXT NOT NULL DEFAULT '0',
		deadline       INTEGER NOT NULL DEFAULT 0,
		salt           TEXT NOT NULL DEFAULT '0',
		epoch          INTEGER NOT NULL DEFAULT 0
	);

	-- Validator-side: destination chain fill events
	CREATE TABLE IF NOT EXISTS fills (
		order_id        TEXT PRIMARY KEY,
		solver          TEXT NOT NULL,
		token_addr      TEXT NOT NULL,
		amount          TEXT NOT NULL,
		recipient       TEXT NOT NULL,
		source_chain_id INTEGER NOT NULL,
		fill_tx_hash    TEXT NOT NULL,
		fill_block      INTEGER NOT NULL,
		fill_tx         TEXT NOT NULL,
		verified        INTEGER NOT NULL DEFAULT 0,
		created_at      INTEGER NOT NULL
	);

	-- Validator signatures per order
	CREATE TABLE IF NOT EXISTS signatures (
		order_id    TEXT NOT NULL,
		signer      TEXT NOT NULL,
		signature   TEXT NOT NULL,
		received_at INTEGER NOT NULL,
		PRIMARY KEY (order_id, signer)
	);

	-- Event deduplication
	CREATE TABLE IF NOT EXISTS processed_events (
		event_key    TEXT PRIMARY KEY,
		order_id     TEXT NOT NULL,
		processed_at INTEGER NOT NULL
	);

	-- Block tracking per chain
	CREATE TABLE IF NOT EXISTS chain_state (
		chain_id   INTEGER PRIMARY KEY,
		last_block INTEGER NOT NULL
	);

	-- Consensus participation tracking (for reputation system)
	CREATE TABLE IF NOT EXISTS consensus_rounds (
		height       INTEGER NOT NULL,
		validator    TEXT NOT NULL,
		signed       INTEGER NOT NULL,
		recorded_at  INTEGER NOT NULL,
		PRIMARY KEY (height, validator)
	);
	`
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	for _, col := range []string{
		"ALTER TABLE orders ADD COLUMN salt TEXT NOT NULL DEFAULT '0'",
		"ALTER TABLE orders ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE locks ADD COLUMN token_addr TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE locks ADD COLUMN fee TEXT NOT NULL DEFAULT '0'",
		"ALTER TABLE locks ADD COLUMN deadline INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE locks ADD COLUMN salt TEXT NOT NULL DEFAULT '0'",
		"ALTER TABLE locks ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0",
	} {
		// Existing databases predate the stateless columns; ADD COLUMN fails on a
		// column that is already there, which is the expected steady state.
		db.Exec(col)
	}

	store := &Store{db: db}
	if err := store.migrateObservations(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate observations: %w", err)
	}
	slog.Info("db initialized", "path", path)
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// ========== Orders (Solver CRUD) ==========

func (s *Store) UpsertOrder(o *StoredOrder) error {
	_, err := s.db.Exec(`
		INSERT OR REPLACE INTO orders
		(order_id, user_addr, token_addr, amount, fee, destination_chain, recipient, solver,
		 status, source_tx_hash, source_block, fill_tx_hash, settle_tx_hash, signature,
		 created_at, filled_at, settled_at, timeout, retry_count, error, updated_at, salt, epoch)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.OrderID, o.User, o.Token, o.Amount, o.Fee, o.DestinationChain, o.Recipient, o.Solver,
		o.Status, o.SourceTxHash, o.SourceBlock, o.FillTxHash, o.SettleTxHash, o.Signature,
		o.CreatedAt, o.FilledAt, o.SettledAt, o.Timeout, o.RetryCount, o.Error,
		time.Now().Unix(), o.Salt, o.Epoch,
	)
	return err
}

func (s *Store) GetOrder(orderID string) (*StoredOrder, error) {
	o := &StoredOrder{}
	err := s.db.QueryRow(`
		SELECT order_id, user_addr, token_addr, amount, fee, destination_chain, recipient, solver,
			   status, source_tx_hash, source_block, fill_tx_hash, settle_tx_hash, signature,
			   created_at, filled_at, settled_at, timeout, retry_count, error, salt, epoch
		FROM orders WHERE order_id = ?`, orderID).Scan(
		&o.OrderID, &o.User, &o.Token, &o.Amount, &o.Fee, &o.DestinationChain, &o.Recipient, &o.Solver,
		&o.Status, &o.SourceTxHash, &o.SourceBlock, &o.FillTxHash, &o.SettleTxHash, &o.Signature,
		&o.CreatedAt, &o.FilledAt, &o.SettledAt, &o.Timeout, &o.RetryCount, &o.Error, &o.Salt, &o.Epoch,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return o, err
}

func (s *Store) UpdateStatus(orderID, status string, extra map[string]interface{}) error {
	fields := []string{"status = ?", "updated_at = ?"}
	args := []interface{}{status, time.Now().Unix()}

	for k, v := range extra {
		col := mapKeyToColumn(k)
		if col != "" {
			fields = append(fields, col+" = ?")
			args = append(args, v)
		}
	}

	args = append(args, orderID)
	query := "UPDATE orders SET " + strings.Join(fields, ", ") + " WHERE order_id = ?"
	_, err := s.db.Exec(query, args...)
	return err
}

func (s *Store) FindOrdersByStatus(statuses []string) ([]*StoredOrder, error) {
	placeholders := make([]string, len(statuses))
	args := make([]interface{}, len(statuses))
	for i, st := range statuses {
		placeholders[i] = "?"
		args[i] = st
	}

	query := fmt.Sprintf(`
		SELECT order_id, user_addr, token_addr, amount, fee, destination_chain, recipient, solver,
			   status, source_tx_hash, source_block, fill_tx_hash, settle_tx_hash, signature,
			   created_at, filled_at, settled_at, timeout, retry_count, error, salt, epoch
		FROM orders WHERE status IN (%s)`, strings.Join(placeholders, ","))

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var orders []*StoredOrder
	for rows.Next() {
		o := &StoredOrder{}
		if err := rows.Scan(
			&o.OrderID, &o.User, &o.Token, &o.Amount, &o.Fee, &o.DestinationChain, &o.Recipient, &o.Solver,
			&o.Status, &o.SourceTxHash, &o.SourceBlock, &o.FillTxHash, &o.SettleTxHash, &o.Signature,
			&o.CreatedAt, &o.FilledAt, &o.SettledAt, &o.Timeout, &o.RetryCount, &o.Error, &o.Salt, &o.Epoch,
		); err != nil {
			return nil, err
		}
		orders = append(orders, o)
	}
	return orders, nil
}

// ========== Locks (Validator) ==========

func (s *Store) UpsertLock(l *StoredLock) error {
	_, err := s.db.Exec(`
		INSERT OR REPLACE INTO locks
		(order_id, user_addr, amount, destination_chain, recipient, source_tx_hash, source_block, verified, created_at,
		 token_addr, fee, deadline, salt, epoch)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.OrderID, l.User, l.Amount, l.DestinationChain, l.Recipient,
		l.SourceTxHash, l.SourceBlock, l.Verified, l.CreatedAt,
		l.Token, l.Fee, l.Deadline, l.Salt, l.Epoch,
	)
	return err
}

func (s *Store) GetLock(orderID string) (*StoredLock, error) {
	l := &StoredLock{}
	err := s.db.QueryRow(`
		SELECT order_id, user_addr, amount, destination_chain, recipient, source_tx_hash, source_block, verified, created_at,
			   token_addr, fee, deadline, salt, epoch
		FROM locks WHERE order_id = ?`, orderID).Scan(
		&l.OrderID, &l.User, &l.Amount, &l.DestinationChain, &l.Recipient,
		&l.SourceTxHash, &l.SourceBlock, &l.Verified, &l.CreatedAt,
		&l.Token, &l.Fee, &l.Deadline, &l.Salt, &l.Epoch,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return l, err
}

func (s *Store) GetPendingLocks() ([]*StoredLock, error) {
	rows, err := s.db.Query(`
		SELECT order_id, user_addr, amount, destination_chain, recipient, source_tx_hash, source_block, verified, created_at,
			   token_addr, fee, deadline, salt, epoch
		FROM locks WHERE verified = 0 ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var locks []*StoredLock
	for rows.Next() {
		l := &StoredLock{}
		if err := rows.Scan(&l.OrderID, &l.User, &l.Amount, &l.DestinationChain, &l.Recipient,
			&l.SourceTxHash, &l.SourceBlock, &l.Verified, &l.CreatedAt,
			&l.Token, &l.Fee, &l.Deadline, &l.Salt, &l.Epoch); err != nil {
			return nil, err
		}
		locks = append(locks, l)
	}
	return locks, nil
}

func (s *Store) MarkLockVerified(orderID string) error {
	_, err := s.db.Exec("UPDATE locks SET verified = 1 WHERE order_id = ?", orderID)
	return err
}

// ========== Fills (Validator) ==========

func (s *Store) UpsertFill(f *StoredFill) error {
	_, err := s.db.Exec(`
		INSERT OR REPLACE INTO fills
		(order_id, solver, token_addr, amount, recipient, source_chain_id, fill_tx_hash, fill_block, fill_tx, verified, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.OrderID, f.Solver, f.Token, f.Amount, f.Recipient,
		f.SourceChainID, f.FillTxHash, f.FillBlock, f.FillTx, f.Verified, f.CreatedAt,
	)
	return err
}

func (s *Store) GetFill(orderID string) (*StoredFill, error) {
	f := &StoredFill{}
	err := s.db.QueryRow(`
		SELECT order_id, solver, token_addr, amount, recipient, source_chain_id, fill_tx_hash, fill_block, fill_tx, verified, created_at
		FROM fills WHERE order_id = ?`, orderID).Scan(
		&f.OrderID, &f.Solver, &f.Token, &f.Amount, &f.Recipient,
		&f.SourceChainID, &f.FillTxHash, &f.FillBlock, &f.FillTx, &f.Verified, &f.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return f, err
}

func (s *Store) GetPendingFills() ([]*StoredFill, error) {
	rows, err := s.db.Query(`
		SELECT order_id, solver, token_addr, amount, recipient, source_chain_id, fill_tx_hash, fill_block, fill_tx, verified, created_at
		FROM fills WHERE verified = 0 ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var fills []*StoredFill
	for rows.Next() {
		f := &StoredFill{}
		if err := rows.Scan(&f.OrderID, &f.Solver, &f.Token, &f.Amount, &f.Recipient,
			&f.SourceChainID, &f.FillTxHash, &f.FillBlock, &f.FillTx, &f.Verified, &f.CreatedAt); err != nil {
			return nil, err
		}
		fills = append(fills, f)
	}
	return fills, nil
}

func (s *Store) MarkFillVerified(orderID string) error {
	_, err := s.db.Exec("UPDATE fills SET verified = 1 WHERE order_id = ?", orderID)
	return err
}

// ========== Signatures ==========

func (s *Store) UpsertSignature(orderID, signer, signature string) error {
	_, err := s.db.Exec(`
		INSERT OR REPLACE INTO signatures (order_id, signer, signature, received_at)
		VALUES (?, ?, ?, ?)`,
		orderID, signer, signature, time.Now().Unix(),
	)
	return err
}

func (s *Store) GetSignatures(orderID string) (map[string]string, error) {
	rows, err := s.db.Query(`
		SELECT signer, signature FROM signatures WHERE order_id = ?`, orderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sigs := make(map[string]string)
	for rows.Next() {
		var signer, sig string
		if err := rows.Scan(&signer, &sig); err != nil {
			return nil, err
		}
		sigs[signer] = sig
	}
	return sigs, nil
}

// ========== Event Dedup ==========

func (s *Store) IsEventProcessed(eventKey string) bool {
	var count int
	s.db.QueryRow("SELECT COUNT(*) FROM processed_events WHERE event_key = ?", eventKey).Scan(&count)
	return count > 0
}

func (s *Store) MarkEventProcessed(eventKey, orderID string) error {
	_, err := s.db.Exec(
		"INSERT INTO processed_events (event_key, order_id, processed_at) VALUES (?, ?, ?)",
		eventKey, orderID, time.Now().Unix(),
	)
	return err
}

// ========== Block Tracking ==========

func (s *Store) GetLastBlock(chainID uint64) uint64 {
	var block uint64
	s.db.QueryRow("SELECT last_block FROM chain_state WHERE chain_id = ?", chainID).Scan(&block)
	return block
}

func (s *Store) SetLastBlock(chainID, block uint64) error {
	_, err := s.db.Exec(
		"INSERT OR REPLACE INTO chain_state (chain_id, last_block) VALUES (?, ?)",
		chainID, block,
	)
	return err
}

// ========== Consensus Rounds ==========

// ConsensusRoundRecord is a lightweight record of one validator's participation in a round.
type ConsensusRoundRecord struct {
	Height    uint64
	Validator string
	Signed    bool
}

func (s *Store) UpsertConsensusRound(height uint64, validator string, signed bool, recordedAt int64) error {
	signedInt := 0
	if signed {
		signedInt = 1
	}
	_, err := s.db.Exec(
		"INSERT OR REPLACE INTO consensus_rounds (height, validator, signed, recorded_at) VALUES (?, ?, ?, ?)",
		height, validator, signedInt, recordedAt,
	)
	return err
}

func (s *Store) GetRecentConsensusRounds(validator string, lastNRounds uint64) ([]ConsensusRoundRecord, error) {
	// Get the most recent N distinct heights for this validator
	rows, err := s.db.Query(`
		SELECT height, validator, signed FROM consensus_rounds
		WHERE validator = ?
		ORDER BY height DESC
		LIMIT ?`, validator, lastNRounds)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rounds []ConsensusRoundRecord
	for rows.Next() {
		var r ConsensusRoundRecord
		var signedInt int
		if err := rows.Scan(&r.Height, &r.Validator, &signedInt); err != nil {
			return nil, err
		}
		r.Signed = signedInt == 1
		rounds = append(rounds, r)
	}
	return rounds, nil
}

// ========== Helpers ==========

func mapKeyToColumn(k string) string {
	switch k {
	case "fillTxHash":
		return "fill_tx_hash"
	case "settleTxHash":
		return "settle_tx_hash"
	case "signature":
		return "signature"
	case "filledAt":
		return "filled_at"
	case "settledAt":
		return "settled_at"
	case "retryCount":
		return "retry_count"
	case "error":
		return "error"
	default:
		return ""
	}
}
