package main

import (
	"math/big"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestBatchWindowThreeBlocksRestartAndReorg(t *testing.T) {
	path := filepath.Join(t.TempDir(), "batch.db")
	s, e := InitStore(path)
	if e != nil {
		t.Fatal(e)
	}
	for head := uint64(100); head <= 102; head++ {
		w, e := s.batchWindow("verifier", "order", head, 3)
		if e != nil || w.First != 100 || w.Deadline != 103 || w.Expired {
			t.Fatalf("bad pre-deadline state: %+v %v", w, e)
		}
	}
	s.Close()
	s, e = InitStore(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	w, e := s.batchWindow("verifier", "order", 103, 3)
	if e != nil || !w.Expired || w.Deadline != 103 {
		t.Fatalf("restart extended deadline: %+v %v", w, e)
	}
	w, e = s.batchWindow("verifier", "order", 99, 3)
	if e != nil || !w.Expired || w.Deadline != 103 {
		t.Fatal("reorg revived expired window")
	}
	if _, e = s.batchWindow("verifier", "order2", 200, 3); e != nil {
		t.Fatal(e)
	}
	w, e = s.batchWindow("verifier", "order2", 199, 3)
	if e != nil || !w.Expired {
		t.Fatal("lowered head restarted batching wait")
	}
	if _, e = s.batchWindow("verifier", "oversize", 200, 4); e == nil {
		t.Fatal("allowed more than three blocks")
	}
	if _, e = s.batchWindow("verifier", "tighten", 200, 3); e != nil {
		t.Fatal(e)
	}
	w, e = s.batchWindow("verifier", "tighten", 201, 1)
	if e != nil || !w.Expired || w.Deadline != 201 {
		t.Fatal("configuration tightening ignored")
	}
}

func TestBatchDecisionJournalAtomicAgainstSingleRefund(t *testing.T) {
	s := testStore(t)
	if e := s.ReserveDecision("b", "refund"); e != nil {
		t.Fatal(e)
	}
	if e := s.ReserveDecisions(map[string]string{"a": "settlement", "b": "settlement"}); e == nil {
		t.Fatal("batch contradicted single refund")
	}
	// a sorts first and was inserted before b conflicted: it MUST roll back.
	var count int
	if e := s.db.QueryRow(`SELECT COUNT(*) FROM signing_decisions WHERE scope='a'`).Scan(&count); e != nil || count != 0 {
		t.Fatal("partial reservation escaped rollback")
	}
	if e := s.ReserveDecisions(map[string]string{"a": "settlement", "c": "settlement"}); e != nil {
		t.Fatal(e)
	}
	if e := s.ReserveDecision("a", "refund"); e == nil {
		t.Fatal("single refund contradicted batch")
	}
	if e := s.ReserveDecision("a", "settlement"); e != nil {
		t.Fatal("single fallback for same economic outcome blocked")
	}
}

func TestBatchConfigurationAndDuplicateSigners(t *testing.T) {
	cfg := DualPathNodeConfig{Committee: &CommitteeConfig{Scheme: "bls"}}
	p, e := cfg.batchOptions()
	if e != nil || p.Disabled || p.MaxWaitBlocks != 3 {
		t.Fatal("wrong bounded BLS default")
	}
	cfg.SettlementBatch = &SettlementBatchConfig{Disabled: true}
	p, e = cfg.batchOptions()
	if e != nil || !p.Disabled {
		t.Fatal("immediate single mode unavailable")
	}
	cfg.SettlementBatch = &SettlementBatchConfig{MaxWaitBlocks: 4}
	if _, e = cfg.batchOptions(); e == nil {
		t.Fatal("accepted four-block wait")
	}
	cfg.SettlementBatch = &SettlementBatchConfig{MaxOrders: 17}
	if _, e = cfg.batchOptions(); e == nil {
		t.Fatal("accepted oversized batch")
	}
	h := BatchHeader{Epoch: big.NewInt(1), Root: common.HexToHash("0x12"), Beneficiary: common.HexToAddress("0x13"), Count: big.NewInt(2)}
	if _, e = aggregateBatch([]BatchShare{{Header: h, Index: 0}, {Header: h, Index: 0}}); e == nil {
		t.Fatal("duplicate signer counted twice")
	}
}

func TestBatchSameHeightReplacementEndsWait(t *testing.T) {
	s := testStore(t)
	first := common.HexToHash("0xaaa").Hex()
	other := common.HexToHash("0xbbb").Hex()
	w, e := s.batchWindow("verifier", "order", 100, 3, first)
	if e != nil || w.Expired {
		t.Fatal(e)
	}
	w, e = s.batchWindow("verifier", "order", 100, 3, other)
	if e != nil || !w.Expired || w.Deadline != 103 {
		t.Fatal("same-height replacement extended wait")
	}
}
