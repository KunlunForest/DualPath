package main

import (
	"errors"
	"math"
	"sort"
	"time"
)

func (s *Store) ReserveDecisions(decisions map[string]string) error {
	if len(decisions) == 0 || len(decisions) > maxSettlementBatch {
		return errors.New("invalid decision batch")
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	scopes := make([]string, 0, len(decisions))
	for scope := range decisions {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		outcome := decisions[scope]
		if scope == "" || outcome == "" {
			return errors.New("empty signing decision")
		}
		if _, e = tx.Exec(`INSERT OR IGNORE INTO signing_decisions(scope,outcome,created_at) VALUES(?,?,?)`, scope, outcome, time.Now().Unix()); e != nil {
			return e
		}
		var old string
		if e = tx.QueryRow(`SELECT outcome FROM signing_decisions WHERE scope=?`, scope).Scan(&old); e != nil {
			return e
		}
		if old != outcome {
			return errors.New("conflicting decision refused by persistent signing journal")
		}
	}
	return tx.Commit()
}

type BatchWindow struct {
	First, Deadline, HighWater uint64
	Expired                    bool
}

// Called only AFTER canonical lock/fill and BOTH finality policies pass. Replays,
// re-proposals, process restarts, and a lowered source head cannot extend a wait.
func (s *Store) batchWindow(verifier, id string, head, maxWait uint64, observedHash ...string) (BatchWindow, error) {
	var out BatchWindow
	if maxWait == 0 || maxWait > maxBatchWaitBlocks || head > math.MaxInt64-maxWait {
		return out, errors.New("invalid source block window")
	}
	tx, e := s.db.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	_, e = tx.Exec(`INSERT OR IGNORE INTO batch_windows(verifier,order_id,first_block,deadline_block,high_water,expired) VALUES(?,?,?,?,?,0)`, verifier, id, head, head+maxWait, head)
	if e != nil {
		return out, e
	}
	var oldHash string
	if e = tx.QueryRow(`SELECT first_block,deadline_block,high_water,expired,head_hash FROM batch_windows WHERE verifier=? AND order_id=?`, verifier, id).Scan(&out.First, &out.Deadline, &out.HighWater, &out.Expired, &oldHash); e != nil {
		return out, e
	}
	// A stricter operator configuration takes effect immediately; a looser one
	// can never extend the deadline of an already eligible order.
	if out.First+maxWait < out.Deadline {
		out.Deadline = out.First + maxWait
	}
	if len(observedHash) == 1 && observedHash[0] != "" {
		if head == out.HighWater && oldHash != "" && oldHash != observedHash[0] {
			out.Expired = true
		}
		if head >= out.HighWater {
			oldHash = observedHash[0]
		}
	}
	if head < out.HighWater {
		out.Expired = true
	}
	if head > out.HighWater {
		out.HighWater = head
	}
	if out.HighWater >= out.Deadline {
		out.Expired = true
	}
	_, e = tx.Exec(`UPDATE batch_windows SET deadline_block=?,high_water=?,expired=?,head_hash=? WHERE verifier=? AND order_id=?`, out.Deadline, out.HighWater, out.Expired, oldHash, verifier, id)
	if e != nil {
		return out, e
	}
	return out, tx.Commit()
}

// Once a batch attempt fails, use the existing individual certificates without
// allocating another batching window. This state survives a process restart.
func (s *Store) expireBatchWindow(verifier, id string) error {
	_, e := s.db.Exec(`UPDATE batch_windows SET expired=1 WHERE verifier=? AND order_id=?`, verifier, id)
	return e
}
