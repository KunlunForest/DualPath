package main

import (
	"context"
	"errors"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

type testChain struct {
	blocks      map[uint64]*types.Header
	logs        map[common.Hash][]types.Log
	head, final uint64
	noFinal     bool
}

func newTestChain() *testChain {
	c := &testChain{blocks: map[uint64]*types.Header{}, logs: map[common.Hash][]types.Log{}}
	for i := uint64(0); i < 6; i++ {
		var parent common.Hash
		if i > 0 {
			parent = c.blocks[i-1].Hash()
		}
		c.blocks[i] = &types.Header{Number: new(big.Int).SetUint64(i), ParentHash: parent, Time: 100 + i, Extra: []byte{1}}
	}
	c.head = 5
	c.final = 2
	return c
}
func (c *testChain) HeaderByNumber(_ context.Context, n *big.Int) (*types.Header, error) {
	height := c.head
	if n != nil {
		if n.Sign() < 0 {
			if c.noFinal {
				return nil, errors.New("unsupported finalized tag")
			}
			height = c.final
		} else {
			height = n.Uint64()
		}
	}
	if height > c.head {
		return nil, errors.New("not found")
	}
	return c.blocks[height], nil
}
func (c *testChain) FilterLogs(_ context.Context, q ethereum.FilterQuery) ([]types.Log, error) {
	if q.BlockHash == nil {
		return nil, errors.New("expected hash-bound scan")
	}
	return c.logs[*q.BlockHash], nil
}
func testStore(t *testing.T) *Store {
	t.Helper()
	s, e := InitStore(filepath.Join(t.TempDir(), "observer.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func TestFinalityIsNotLatest(t *testing.T) {
	c := newTestChain()
	ref := EventRef{BlockNumber: 4, BlockHash: c.blocks[4].Hash().Hex(), TxHash: common.HexToHash("0x01").Hex()}
	if _, e := checkEventFinality(context.Background(), c, FinalityPolicy{}, ref); !errors.Is(e, ErrNotFinal) {
		t.Fatalf("latest was accepted: %v", e)
	}
	c.final = 4
	if _, e := checkEventFinality(context.Background(), c, FinalityPolicy{}, ref); e != nil {
		t.Fatal(e)
	}
}
func TestFinalityRejectsOrphan(t *testing.T) {
	c := newTestChain()
	c.final = 5
	ref := EventRef{BlockNumber: 4, BlockHash: common.HexToHash("0xbad").Hex(), TxHash: common.HexToHash("0x01").Hex()}
	if _, e := checkEventFinality(context.Background(), c, FinalityPolicy{}, ref); !errors.Is(e, ErrOrphan) {
		t.Fatalf("orphan accepted: %v", e)
	}
}
func TestUnsupportedFinalizedDoesNotDowngrade(t *testing.T) {
	c := newTestChain()
	c.noFinal = true
	if _, e := finalityHead(context.Background(), c, FinalityPolicy{}); e == nil {
		t.Fatal("silently downgraded to latest")
	}
}
func TestConfirmationPolicyIsExplicit(t *testing.T) {
	c := newTestChain()
	h, e := finalityHead(context.Background(), c, FinalityPolicy{Mode: "confirmations", Confirmations: 3})
	if e != nil || h.Number.Uint64() != 3 {
		t.Fatalf("wrong confirmation depth: %v", e)
	}
	for _, p := range []FinalityPolicy{{Mode: "safe"}, {Mode: "confirmations"}, {Mode: "finalized", Confirmations: 2}} {
		if _, e := p.normalized(); e == nil {
			t.Fatal("invalid policy accepted", p)
		}
	}
}
func TestMissingEventHashFailsClosed(t *testing.T) {
	if _, e := checkEventFinality(context.Background(), newTestChain(), FinalityPolicy{}, EventRef{}); e == nil {
		t.Fatal("legacy event without block hash accepted")
	}
}

func observerFixture(t *testing.T) (*Store, *testChain, func() error, string) {
	t.Helper()
	s := testStore(t)
	c := newTestChain()
	id := common.HexToHash("0x1234").Hex()
	address := common.HexToAddress("0x1234")
	topic := common.HexToHash("0x55")
	l := types.Log{Address: address, BlockNumber: 4, BlockHash: c.blocks[4].Hash(), TxHash: common.HexToHash("0x67"), Topics: []common.Hash{topic, common.HexToHash(id)}, Index: 0}
	c.logs[l.BlockHash] = []types.Log{l}
	scan := func() error {
		return scanCanonical(context.Background(), s, c, ChainConfig{ChainID: 2}, address, topic, func(l types.Log) (observedEvent, error) {
			return observedEvent{Kind: "fill", OrderID: id, Fill: &StoredFill{OrderID: id, Solver: address.Hex(), Token: common.Address{}.Hex(), Amount: "100", Recipient: address.Hex(), SourceChainID: 1, FillTxHash: common.HexToHash("0x99").Hex(), FillBlock: l.BlockNumber, FillTx: l.TxHash.Hex(), CreatedAt: 100}}, nil
		}, nil)
	}
	return s, c, scan, id
}
func TestObserverSameHeightReplacement(t *testing.T) {
	s, c, scan, id := observerFixture(t)
	if e := scan(); e != nil {
		t.Fatal(e)
	}
	if f, _ := s.GetFill(id); f == nil {
		t.Fatal("fill missing")
	}
	c.blocks[4] = &types.Header{Number: big.NewInt(4), ParentHash: c.blocks[3].Hash(), Time: 104, Extra: []byte{2}}
	c.blocks[5] = &types.Header{Number: big.NewInt(5), ParentHash: c.blocks[4].Hash(), Time: 105, Extra: []byte{2}}
	if e := scan(); e != nil {
		t.Fatal(e)
	}
	if f, _ := s.GetFill(id); f != nil {
		t.Fatal("orphan fill survived")
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM event_history WHERE orphan=1`).Scan(&n)
	if n != 1 {
		t.Fatal("orphan evidence was deleted")
	}
	height, hash, ok, e := s.latestObservedBlock(2)
	if e != nil || !ok || height != 5 || hash != c.blocks[5].Hash().Hex() {
		t.Fatal("wrong cursor")
	}
}
func TestObserverHeadRegression(t *testing.T) {
	s, c, scan, id := observerFixture(t)
	if e := scan(); e != nil {
		t.Fatal(e)
	}
	c.head = 3
	if e := scan(); e != nil {
		t.Fatal(e)
	}
	if f, _ := s.GetFill(id); f != nil {
		t.Fatal("removed fill survived head regression")
	}
}
func TestObserverFinalityViolationHalts(t *testing.T) {
	s, c, scan, _ := observerFixture(t)
	if e := scan(); e != nil {
		t.Fatal(e)
	}
	if e := s.RecordFinality(2, c.blocks[4]); e != nil {
		t.Fatal(e)
	}
	c.head = 3
	if e := scan(); e == nil {
		t.Fatal("finality violation treated as normal reorg")
	}
	if e := s.CheckChain(2); e == nil {
		t.Fatal("halt not persisted")
	}
}
func TestObserverDatabaseFailureDoesNotAdvance(t *testing.T) {
	s, _, scan, _ := observerFixture(t)
	if _, e := s.db.Exec(`CREATE TRIGGER reject_fill BEFORE INSERT ON fills BEGIN SELECT RAISE(FAIL,'injected write failure'); END;`); e != nil {
		t.Fatal(e)
	}
	if e := scan(); e == nil {
		t.Fatal("injected DB failure ignored")
	}
	height, _, _, e := s.latestObservedBlock(2)
	if e != nil || height != 3 {
		t.Fatal("cursor advanced beyond failed event")
	}
	var count int
	s.db.QueryRow(`SELECT COUNT(*) FROM event_history`).Scan(&count)
	if count != 0 {
		t.Fatal("partial event transaction committed")
	}
}
func TestObserverRescansAfterRestart(t *testing.T) {
	s, c, scan, id := observerFixture(t)
	if e := scan(); e != nil {
		t.Fatal(e)
	}
	s.db.Exec(`DELETE FROM observed_blocks WHERE height>3`)
	c.head = 5
	if e := scan(); e != nil {
		t.Fatal(e)
	}
	var count int
	s.db.QueryRow(`SELECT COUNT(*) FROM event_history WHERE order_id=?`, id).Scan(&count)
	if count != 1 {
		t.Fatal("replay duplicated evidence")
	}
}
func TestSigningJournalSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sign.db")
	s, e := InitStore(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ReserveDecision("epoch:order:terminal", "settlement"); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = InitStore(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.ReserveDecision("epoch:order:terminal", "refund"); e == nil {
		t.Fatal("signed conflicting terminal after restart")
	}
	if e = s.ReserveDecision("epoch:order:terminal", "settlement"); e != nil {
		t.Fatal("same outcome rejected")
	}
	if e = s.ReserveDecision("epoch:order:assignment", "solver"); e != nil {
		t.Fatal("independent assignment slot rejected")
	}
}
func TestPolicyHashCanonicalAndSensitive(t *testing.T) {
	c := DualPathNodeConfig{SourceChain: ChainConfig{ChainID: 1}, DestinationChains: []ChainConfig{{ChainID: 3}, {ChainID: 2}}}
	a, e := c.FinalityPolicyHash()
	if e != nil {
		t.Fatal(e)
	}
	c.DestinationChains[0], c.DestinationChains[1] = c.DestinationChains[1], c.DestinationChains[0]
	b, _ := c.FinalityPolicyHash()
	if a != b {
		t.Fatal("order-dependent policy")
	}
	c.DestinationChains[0].Finality = FinalityPolicy{Mode: "confirmations", Confirmations: 2}
	b, _ = c.FinalityPolicyHash()
	if a == b {
		t.Fatal("risk policy not bound")
	}
}
func TestDecisionOutcomeIgnoresCheckpointAdvance(t *testing.T) {
	a := newStatement(big.NewInt(1), common.HexToHash("0x1"), common.HexToHash("0x2"), 2, OrderTerms{Beneficiary: common.HexToAddress("0x3"), Amount: big.NewInt(100), Chain: big.NewInt(2), Deadline: big.NewInt(1)})
	b := a
	b.DestinationBlockHash = common.HexToHash("0x4")
	if a.outcome() != b.outcome() {
		t.Fatal("checkpoint change falsely slashable")
	}
	b.Kind = 3
	if a.outcome() == b.outcome() {
		t.Fatal("settlement/refund not exclusive")
	}
}

func TestConflictingFinalizedAnchorCannotBeIgnored(t *testing.T) {
	s := testStore(t)
	c := newTestChain()
	if err := s.RecordFinality(2, c.blocks[4]); err != nil {
		t.Fatal(err)
	}
	conflict := *c.blocks[4]
	conflict.Extra = []byte{9}
	if err := s.RecordFinality(2, &conflict); err == nil {
		t.Fatal("conflicting anchor accepted")
	}
	if err := s.CheckChain(2); err == nil {
		t.Fatal("finality violation did not persist a halt")
	}
}

func TestLockFillMatchingBindsAssetChainAndVault(t *testing.T) {
	s, _, scan, id := observerFixture(t)
	if err := scan(); err != nil {
		t.Fatal(err)
	}
	fill, err := s.GetFill(id)
	if err != nil {
		t.Fatal(err)
	}
	lock := &StoredLock{OrderID: id, Amount: "100", DestinationChain: 2, Recipient: common.BytesToHash(common.HexToAddress(fill.Recipient).Bytes()).Hex()}
	if err := s.UpsertOrder(&StoredOrder{OrderID: id, Token: common.Address{}.Hex()}); err != nil {
		t.Fatal(err)
	}
	cfg := DualPathNodeConfig{SourceChain: ChainConfig{ChainID: 1}, DestinationChains: []ChainConfig{{ChainID: 2}}}
	cfg.Contracts.FillVaults = map[uint64]string{2: common.HexToAddress("0x1234").Hex()}
	ve := &ValidatorEngine{cfg: cfg, store: s}
	if !ve.verifyMatch(lock, fill) {
		t.Fatal("valid lock/fill rejected")
	}
	for _, change := range []func(*StoredFill){
		func(f *StoredFill) { f.Token = common.HexToAddress("0x55").Hex() },
		func(f *StoredFill) { f.SourceChainID = 9 },
		func(f *StoredFill) { f.Amount = "99" },
		func(f *StoredFill) { f.Recipient = common.HexToAddress("0xffff").Hex() },
	} {
		copy := *fill
		change(&copy)
		if ve.verifyMatch(lock, &copy) {
			t.Fatal("mismatched fill accepted")
		}
	}
	ve.cfg.Contracts.FillVaults[2] = common.HexToAddress("0x9999").Hex()
	if ve.verifyMatch(lock, fill) {
		t.Fatal("wrong destination vault accepted")
	}
	ve.cfg.Contracts.FillVaults[2] = common.HexToAddress("0x1234").Hex()
	lock.DestinationChain = 3
	if ve.verifyMatch(lock, fill) {
		t.Fatal("fill on another chain accepted")
	}
}
