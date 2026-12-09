package main

import (
	"os"
	"testing"
)

// TestStoreOrderLifecycle verifies the complete order state machine through SQLite.
func TestStoreOrderLifecycle(t *testing.T) {
	dbPath := "/tmp/sv_test_orders.db"
	os.Remove(dbPath)
	defer os.Remove(dbPath)

	store, err := InitStore(dbPath)
	if err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	defer store.Close()

	// 1. Insert order
	order := &StoredOrder{
		OrderID:          "0xabc1230000000000000000000000000000000000000000000000000000000000",
		User:             "0xuser",
		Token:            "0x0000000000000000000000000000000000000000",
		Amount:           "1000000000000000000",
		Fee:              "5000000000000000",
		DestinationChain: 31338,
		Recipient:        "0xrecipient0000000000000000000000000000000000000000000000000000",
		Status:           StatusPending,
		SourceTxHash:     "0xtx123",
		SourceBlock:      100,
		CreatedAt:        1700000000,
		Timeout:          1700003600,
	}
	if err := store.UpsertOrder(order); err != nil {
		t.Fatalf("UpsertOrder: %v", err)
	}

	// 2. Read back
	got, err := store.GetOrder(order.OrderID)
	if err != nil || got == nil {
		t.Fatalf("GetOrder: err=%v, nil=%v", err, got == nil)
	}
	if got.Status != StatusPending {
		t.Errorf("expected PENDING, got %s", got.Status)
	}

	// 3. Status transitions
	transitions := []struct {
		status string
		extra  map[string]interface{}
	}{
		{StatusAssigned, nil},
		{StatusFilling, nil},
		{StatusFilled, map[string]interface{}{"fillTxHash": "0xfill111", "filledAt": int64(1700000010)}},
		{StatusAwaitingSig, map[string]interface{}{"signature": "0xsig"}},
		{StatusSettling, nil},
		{StatusSettled, map[string]interface{}{"settleTxHash": "0xsettle222", "settledAt": int64(1700000030)}},
	}
	for _, tr := range transitions {
		if err := store.UpdateStatus(order.OrderID, tr.status, tr.extra); err != nil {
			t.Fatalf("UpdateStatus to %s: %v", tr.status, err)
		}
		got, _ := store.GetOrder(order.OrderID)
		if got.Status != tr.status {
			t.Errorf("after UpdateStatus(%s): got %s", tr.status, got.Status)
		}
	}

	// 4. Find stuck orders
	stuck, err := store.FindOrdersByStatus([]string{StatusAssigned, StatusFilling})
	if err != nil {
		t.Fatalf("FindOrdersByStatus: %v", err)
	}
	if len(stuck) != 0 {
		t.Errorf("expected 0 stuck orders after settling, got %d", len(stuck))
	}
}

// TestStoreLockFillMatching verifies the validator-side lock/fill flow.
func TestStoreLockFillMatching(t *testing.T) {
	dbPath := "/tmp/sv_test_match.db"
	os.Remove(dbPath)
	defer os.Remove(dbPath)

	store, err := InitStore(dbPath)
	if err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	defer store.Close()

	orderID := "0xmatch0000000000000000000000000000000000000000000000000000000000"

	// Insert lock
	lock := &StoredLock{
		OrderID:          orderID,
		User:             "0xuser",
		Amount:           "1000000000000000000",
		DestinationChain: 31338,
		Recipient:        "0xrecipient0000000000000000000000000000000000000000000000000000",
		SourceTxHash:     "0xlocktx",
		SourceBlock:      200,
		CreatedAt:        1700000100,
	}
	store.UpsertLock(lock)

	// Insert matching fill
	fill := &StoredFill{
		OrderID:       orderID,
		Solver:        "0xsolver",
		Token:         "0x0000000000000000000000000000000000000000",
		Amount:        "1000000000000000000",
		Recipient:     "0xrecipient0000000000000000000000000000000000000000000000000000",
		SourceChainID: 31338,
		FillTxHash:    "0xfilltx",
		FillBlock:     50,
		FillTx:        "0xfilltx",
		CreatedAt:     1700000120,
	}
	store.UpsertFill(fill)

	// Verify match criteria
	gotLock, _ := store.GetLock(orderID)
	gotFill, _ := store.GetFill(orderID)

	if gotLock.Amount != gotFill.Amount {
		t.Errorf("amount mismatch: lock=%s fill=%s", gotLock.Amount, gotFill.Amount)
	}
	if gotLock.DestinationChain != gotFill.SourceChainID {
		t.Errorf("chain mismatch: lock=%d fill=%d", gotLock.DestinationChain, gotFill.SourceChainID)
	}

	// Mark verified
	store.MarkLockVerified(orderID)
	store.MarkFillVerified(orderID)

	// Pending should be empty
	pendingLocks, _ := store.GetPendingLocks()
	pendingFills, _ := store.GetPendingFills()
	if len(pendingLocks) != 0 {
		t.Errorf("expected 0 pending locks, got %d", len(pendingLocks))
	}
	if len(pendingFills) != 0 {
		t.Errorf("expected 0 pending fills, got %d", len(pendingFills))
	}
}

// TestStoreConsensusRounds verifies consensus participation tracking.
func TestStoreConsensusRounds(t *testing.T) {
	dbPath := "/tmp/sv_test_consensus.db"
	os.Remove(dbPath)
	defer os.Remove(dbPath)

	store, err := InitStore(dbPath)
	if err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	defer store.Close()

	// Record rounds
	for h := uint64(1); h <= 10; h++ {
		store.UpsertConsensusRound(h, "0xvalidatorA", true, 1700000000+int64(h))
		store.UpsertConsensusRound(h, "0xvalidatorB", h%3 != 0, 1700000000+int64(h)) // B misses every 3rd
	}

	// Check participation
	rounds, err := store.GetRecentConsensusRounds("0xvalidatorB", 10)
	if err != nil {
		t.Fatalf("GetRecentConsensusRounds: %v", err)
	}
	signed := 0
	for _, r := range rounds {
		if r.Signed {
			signed++
		}
	}
	// B misses rounds 3, 6, 9 → signed 7 out of 10
	if signed != 7 {
		t.Errorf("expected 7 signed rounds, got %d", signed)
	}
}

// TestStoreEventDedup verifies that events are not processed twice.
func TestStoreEventDedup(t *testing.T) {
	dbPath := "/tmp/sv_test_dedup.db"
	os.Remove(dbPath)
	defer os.Remove(dbPath)

	store, err := InitStore(dbPath)
	if err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	defer store.Close()

	eventKey := "src:31337:0xtxhash:0"
	if store.IsEventProcessed(eventKey) {
		t.Error("event should not be processed yet")
	}

	store.MarkEventProcessed(eventKey, "0xorder1")
	if !store.IsEventProcessed(eventKey) {
		t.Error("event should be marked as processed")
	}
}
