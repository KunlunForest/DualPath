//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"testing"
	"time"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/eth/tracers"
	"github.com/ethereum/go-ethereum/node"
)

func (f *committeeEVM) makeBatch(statements []CertificateStatement, terms []OrderTerms, indices ...int) (BatchProposal, []OrderTerms, BatchProof, [][32]byte) {
	f.t.Helper()
	type pair struct {
		s CertificateStatement
		t OrderTerms
	}
	pairs := make([]pair, len(statements))
	for i := range pairs {
		pairs[i] = pair{statements[i], terms[i]}
	}
	sort.Slice(pairs, func(i, j int) bool { return bytes.Compare(pairs[i].s.OrderId[:], pairs[j].s.OrderId[:]) < 0 })
	p := BatchProposal{Header: BatchHeader{Epoch: pairs[0].s.Epoch, Beneficiary: pairs[0].s.Beneficiary, Count: big.NewInt(int64(len(pairs)))}}
	sortedTerms := make([]OrderTerms, len(pairs))
	leaves := make([][32]byte, len(pairs))
	for i, pair := range pairs {
		p.Statements = append(p.Statements, pair.s)
		sortedTerms[i] = pair.t
		digest := f.call(f.verifier, "certificateDigest", pair.s, pair.t)[0].([32]byte)
		leaves[i] = batchLeaf(digest)
	}
	var e error
	p.Header.Root, e = batchRoot(leaves)
	if e != nil {
		f.t.Fatal(e)
	}
	digest := f.call(f.verifier, "batchDigest", p.Header)[0].([32]byte)
	var shares []BatchShare
	for _, index := range indices {
		sig, e := bls.Sign(f.ikms[index], digest[:])
		if e != nil {
			f.t.Fatal(e)
		}
		shares = append(shares, BatchShare{Header: p.Header, Index: uint64(index), Signature: common.Bytes2Hex(sig)})
	}
	proof, e := aggregateBatch(shares)
	if e != nil {
		f.t.Fatal(e)
	}
	return p, sortedTerms, proof, leaves
}

func (f *committeeEVM) syntheticBatchOrders(count int, beneficiary common.Address) ([]CertificateStatement, []OrderTerms) {
	var statements []CertificateStatement
	var terms []OrderTerms
	for i := 0; i < count; i++ {
		s, o := f.createOrderSalt(big.NewInt(int64(100 + i)))
		s.Kind = 2
		s.Beneficiary = beneficiary
		s.FillRecordHash = common.BigToHash(big.NewInt(int64(1000 + i)))
		s.DestinationBlockHash = common.HexToHash("0xab")
		s.DestinationTxHash = common.HexToHash("0xcd")
		s.DestinationTimestamp = new(big.Int).Sub(o.Terms.Deadline, big.NewInt(1))
		statements = append(statements, s)
		terms = append(terms, f.termsFor(o, beneficiary, s.FillRecordHash))
	}
	return statements, terms
}

func TestBatchSettlementAtomicReplayAndFallback(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	s, terms := f.syntheticBatchOrders(3, f.address(9))
	p, terms, proof, _ := f.makeBatch(s, terms, 0, 1, 2, 3)
	before, _ := f.backend.Client().BalanceAt(context.Background(), f.address(9), nil)
	f.tx(f.book, 0, nil, "settleBatch", p.Statements, terms, proof)
	after, _ := f.backend.Client().BalanceAt(context.Background(), f.address(9), nil)
	if new(big.Int).Sub(after, before).Cmp(new(big.Int).Mul(eth, big.NewInt(3))) != 0 {
		t.Fatal("incorrect combined payout")
	}
	for i, s := range p.Statements {
		if !f.call(f.book, "isSpent", s.OrderId)[0].(bool) {
			t.Fatal("missing terminal state")
		}
		f.reject(f.book, 0, nil, "settleOrder", s.OrderId, terms[i], f.encode(f.proof(s, terms[i], 1, 0, 1, 2, 3)))
	}
	if f.call(f.registry, "epoch", big.NewInt(1))[4].(*big.Int).Sign() != 0 {
		t.Fatal("liability count not closed")
	}
	f.reject(f.book, 0, nil, "settleBatch", p.Statements, terms, proof)
	f.reject(f.verifier, 0, nil, "closeOrders", big.NewInt(1), big.NewInt(1))
	f.reject(f.registry, 0, nil, "closeOrders", big.NewInt(1), big.NewInt(1))

	// A raced leaf reverts the complete batch, without spending the other leaf.
	f2 := newCommitteeEVM(t)
	f2.setup()
	ss, tt := f2.syntheticBatchOrders(2, f2.address(9))
	pp, tt, pf, _ := f2.makeBatch(ss, tt, 0, 1, 2, 3)
	first := pp.Statements[0]
	f2.tx(f2.book, 0, nil, "settleOrder", first.OrderId, tt[0], f2.encode(f2.proof(first, tt[0], 1, 0, 1, 2, 3)))
	f2.reject(f2.book, 0, nil, "settleBatch", pp.Statements, tt, pf)
	second := pp.Statements[1]
	if f2.call(f2.book, "isSpent", second.OrderId)[0].(bool) {
		t.Fatal("partial batch mutation")
	}
	f2.tx(f2.book, 0, nil, "settleOrder", second.OrderId, tt[1], f2.encode(f2.proof(second, tt[1], 1, 0, 1, 2, 3)))
}

func TestBatchRejectsAdversarialLeavesAndSignatures(t *testing.T) {
	for _, name := range []string{"duplicate", "wrong_amount", "late_fill", "missing_anchor", "fake_escrow", "wrong_epoch", "mixed_beneficiary", "wrong_root", "wrong_count", "low_quorum", "bitmap_relabel", "legacy_signature", "tampered_terms"} {
		t.Run(name, func(t *testing.T) {
			f := newCommitteeEVM(t)
			f.setup()
			s, terms := f.syntheticBatchOrders(2, f.address(9))
			switch name {
			case "duplicate":
				s[1], terms[1] = s[0], terms[0]
			case "wrong_amount":
				s[0].Amount = new(big.Int).Add(s[0].Amount, big.NewInt(1))
			case "late_fill":
				s[0].DestinationTimestamp = new(big.Int).Add(terms[0].Deadline, big.NewInt(1))
			case "missing_anchor":
				s[0].SourceTxHash = [32]byte{}
			case "fake_escrow":
				terms[0].Salt = big.NewInt(99999)
				s[0].OrderId = f.call(f.book, "deriveId", terms[0])[0].([32]byte)
				s[0].OrderCommitment = f.call(f.verifier, "commitmentOf", s[0].OrderId, terms[0])[0].([32]byte)
			case "wrong_epoch":
				f.tx(f.registry, 0, nil, "createEpoch", f.members[:4], uint16(3), uint16(1), common.HexToHash("0xabc"))
				for i := range s {
					s[i].Epoch = big.NewInt(2)
				}
			case "mixed_beneficiary":
				s[0].Beneficiary = f.address(8)
				terms[0].Beneficiary = f.address(8)
			}
			indices := []int{0, 1, 2, 3}
			if name == "low_quorum" {
				indices = []int{0, 1, 2}
			}
			p, terms, pf, _ := f.makeBatch(s, terms, indices...)
			switch name {
			case "wrong_root":
				pf.Header.Root = common.HexToHash("0xdead")
			case "wrong_count":
				pf.Header.Count = big.NewInt(3)
			case "bitmap_relabel":
				pf.SignerBitmap = big.NewInt(1)
			case "legacy_signature":
				pf.Signature = f.proof(p.Statements[0], terms[0], 1, 0, 1, 2, 3).Signature
			case "tampered_terms":
				terms[0].Recipient = common.HexToHash("0x123")
			}
			f.reject(f.book, 0, nil, "settleBatch", p.Statements, terms, pf)
			if f.call(f.registry, "epoch", big.NewInt(1))[4].(*big.Int).Cmp(big.NewInt(2)) != 0 {
				t.Fatal("rejected batch changed liability")
			}
		})
	}
}

func TestBatchBeneficiaryAbstentionAndCallbackReplay(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	s, terms := f.syntheticBatchOrders(2, f.members[0])
	p, terms, pf, _ := f.makeBatch(s, terms, 0, 1, 2, 3)
	f.reject(f.book, 0, nil, "settleBatch", p.Statements, terms, pf)

	f2 := newCommitteeEVM(t)
	f2.setup()
	receiver := f2.deploy("PayoutReplayHarness")
	ss, tt := f2.syntheticBatchOrders(2, receiver.address)
	pp, tt, proof, _ := f2.makeBatch(ss, tt, 0, 1, 2, 3)
	// Try a different leaf's individual settlement from the batched payout callback.
	leaf := pp.Statements[1]
	data, e := f2.book.abi.Pack("settleOrder", leaf.OrderId, tt[1], f2.encode(f2.proof(leaf, tt[1], 1, 0, 1, 2, 3)))
	if e != nil {
		t.Fatal(e)
	}
	f2.tx(receiver, 0, nil, "arm", f2.book.address, data)
	f2.tx(f2.book, 0, nil, "settleBatch", pp.Statements, tt, proof)
	if f2.call(receiver, "replaySucceeded")[0].(bool) {
		t.Fatal("callback replay succeeded")
	}
	if f2.call(receiver, "attempts")[0].(*big.Int).Sign() == 0 {
		t.Fatal("callback not exercised")
	}
}

func TestBatchMerkleAccountabilityAndDomainBinding(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	s, terms := f.syntheticBatchOrders(3, f.address(9))
	p, terms, pf, leaves := f.makeBatch(s, terms, 0)
	for i := range leaves {
		path, e := batchPath(leaves, i)
		if e != nil {
			t.Fatal(e)
		}
		evidence := BatchEvidence{pf, p.Statements[i], big.NewInt(int64(i)), path}
		if !f.call(f.verifier, "verifyBatchEvidence", evidence, terms[i])[0].(bool) {
			t.Fatal("valid leaf rejected")
		}
		bad := evidence
		bad.Index = big.NewInt(99)
		if f.call(f.verifier, "verifyBatchEvidence", bad, terms[i])[0].(bool) {
			t.Fatal("invalid index accepted")
		}
		bad = evidence
		bad.Siblings = append(append([][32]byte{}, path...), common.Hash{})
		if f.call(f.verifier, "verifyBatchEvidence", bad, terms[i])[0].(bool) {
			t.Fatal("extra branch accepted")
		}
	}
	path, _ := batchPath(leaves, 0)
	a := BatchEvidence{pf, p.Statements[0], big.NewInt(0), path}
	b := a.Statement
	tb := terms[0]
	b.Beneficiary = f.address(8)
	tb.Beneficiary = f.address(8)
	single := f.proof(b, tb, 1, 0)
	before := new(big.Int).Set(f.call(f.registry, "stake", f.members[0])[0].(*big.Int))
	f.tx(f.manager, 10, nil, "submitBatchSingleEvidence", a, terms[0], single, tb)
	after := new(big.Int).Set(f.call(f.registry, "stake", f.members[0])[0].(*big.Int))
	if before.Cmp(after) <= 0 {
		t.Fatal("root signer was not slashed")
	}
	// The same order/slot/member cannot be slashed again through a second API.
	pp, tt, pff, ll := f.makeBatch([]CertificateStatement{b}, []OrderTerms{tb}, 0)
	pathB, _ := batchPath(ll, 0)
	bb := BatchEvidence{pff, pp.Statements[0], big.NewInt(0), pathB}
	f.tx(f.manager, 10, nil, "submitBatchBatchEvidence", a, terms[0], bb, tt[0])
	if f.call(f.registry, "stake", f.members[0])[0].(*big.Int).Cmp(after) != 0 {
		t.Fatal("evidence API double-slashed signer")
	}
	// Compatible economic outcomes in two roots must NOT be slashable.
	same := a.Statement
	same.SourceBlockHash = common.HexToHash("0xf00d")
	pSame, tSame, pfSame, lSame := f.makeBatch([]CertificateStatement{same}, []OrderTerms{terms[0]}, 0)
	samePath, _ := batchPath(lSame, 0)
	evSame := BatchEvidence{pfSame, pSame.Statements[0], big.NewInt(0), samePath}
	f.reject(f.manager, 10, nil, "submitBatchBatchEvidence", a, terms[0], evSame, tSame[0])
	// A signature on the same header at another verifier is not reusable.
	other := f.deploy("AccountableVerifier", f.registry.address)
	f.tx(other, 0, nil, "bindOrderBook", f.book.address)
	f.tx(other, 0, nil, "setRoute", big.NewInt(31338), common.Address{}, common.HexToAddress("0x1234"), common.Address{})
	if f.call(other, "verifyBatchEvidence", a, terms[0])[0].(bool) {
		t.Fatal("cross-deployment root replay accepted")
	}
}

func TestGasBatchLifecycle(t *testing.T) {
	for _, count := range []int{1, 2, 4, 8, 16} {
		t.Run(fmt.Sprintf("orders_%d", count), func(t *testing.T) {
			// n=6/q=4/f=1, five signers, independent solver; one withheld share.
			f := accountableFixtureWithFault(t, 6, 4, 1)
			destination := newGasEVM(t, 10, func(_ *node.Config, cfg *ethconfig.Config) {
				copy := *cfg.Genesis.Config
				copy.ChainID = big.NewInt(31339)
				cfg.Genesis.Config = &copy
			})
			vault := destination.deployDest("FillVault")
			destination.tx(vault, 0, nil, "bindRoute", big.NewInt(1337), f.book.address, common.Address{}, common.Address{})
			chain := big.NewInt(31339)
			f.tx(f.verifier, 0, nil, "setRoute", chain, common.Address{}, vault.address, common.Address{})
			recipient := f.address(8)
			var statements []CertificateStatement
			var terms []OrderTerms
			var createGas, fillGas uint64
			for i := 0; i < count; i++ {
				create := f.tx(f.book, 0, eth, "createOrderETH", chain, common.BytesToHash(recipient.Bytes()), f.deadline(), big.NewInt(int64(i+100)))
				id, ctx := f.orderLocked(create)
				fill := destination.tx(vault, 7, ctx.Terms.Amount, "fillCommittedETH", id, committedFillTerms(1337, f.book.address, ctx.Terms), create.TxHash)
				record, e := ParseFillTxHash(vault.abi, vault.address, fill, id)
				if e != nil {
					t.Fatal(e)
				}
				s := f.statement(id, ctx, 2, f.address(7), record)
				s.SourceBlock, s.SourceBlockHash, s.SourceTxHash = create.BlockNumber, create.BlockHash, create.TxHash
				s.DestinationBlock, s.DestinationBlockHash, s.DestinationTxHash = fill.BlockNumber, fill.BlockHash, fill.TxHash
				h, e := destination.backend.Client().HeaderByNumber(context.Background(), fill.BlockNumber)
				if e != nil {
					t.Fatal(e)
				}
				s.DestinationTimestamp = new(big.Int).SetUint64(h.Time)
				for _, l := range create.Logs {
					if l.Address == f.book.address {
						s.SourceLogIndex = new(big.Int).SetUint64(uint64(l.Index))
					}
				}
				for _, l := range fill.Logs {
					if l.Address == vault.address {
						s.DestinationLogIndex = new(big.Int).SetUint64(uint64(l.Index))
					}
				}
				statements = append(statements, s)
				terms = append(terms, f.termsFor(ctx, f.address(7), record))
				createGas += create.GasUsed
				fillGas += fill.GasUsed
			}
			var settlement uint64
			if count == 1 {
				s := statements[0]
				settlement = f.tx(f.book, 0, nil, "settleOrder", s.OrderId, terms[0], f.encode(f.proof(s, terms[0], 1, 0, 1, 2, 3, 4))).GasUsed
			} else {
				p, tt, pf, _ := f.makeBatch(statements, terms, 0, 1, 2, 3, 4)
				settlement = f.tx(f.book, 0, nil, "settleBatch", p.Statements, tt, pf).GasUsed
			}
			total := createGas + fillGas + settlement
			t.Logf("batch/BLS n=6 q=4 f=1 orders=%d createSum=%d fillSum=%d settleBatch=%d total=%d average=%d", count, createGas, fillGas, settlement, total, total/uint64(count))
			// Commitment-bound fills add domain, route and term verification.
			// Preserve the original 280k bar for >=4; explicitly budget 285k
			// for two orders (previously ~277k). This is a measured safety cost.
			budget := uint64(280000)
			if count == 2 {
				budget = 285000
			}
			if count >= 2 && total/uint64(count) >= budget {
				t.Fatalf("batch average exceeds committed-fill budget %d: %d", budget, total/uint64(count))
			}
		})
	}
}

func TestBatchRefundRaceRetainsOtherEscrow(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	s, tt := f.syntheticBatchOrders(2, f.address(9))
	p, tt, pf, _ := f.makeBatch(s, tt, 0, 1, 2, 3)
	refund := p.Statements[0]
	rt := tt[0]
	refund.Kind = 3
	refund.Beneficiary = rt.User
	refund.FillRecordHash = [32]byte{}
	refund.DestinationTxHash = [32]byte{}
	refund.DestinationTimestamp = new(big.Int).Add(rt.Deadline, big.NewInt(1))
	rt.Beneficiary = rt.User
	rt.FillRecordHash = [32]byte{}
	if e := f.backend.AdjustTime(1900 * time.Second); e != nil {
		t.Fatal(e)
	}
	f.tx(f.book, 0, nil, "refundCertified", refund.OrderId, rt, f.encode(f.proof(refund, rt, 1, 0, 1, 2, 3)))
	f.reject(f.book, 0, nil, "settleBatch", p.Statements, tt, pf)
	if f.call(f.book, "isSpent", p.Statements[1].OrderId)[0].(bool) {
		t.Fatal("refund race spent unrelated leaf")
	}
	leaf := p.Statements[1]
	f.tx(f.book, 0, nil, "settleOrder", leaf.OrderId, tt[1], f.encode(f.proof(leaf, tt[1], 1, 0, 1, 2, 3)))
}

func TestBatchMixedAssetsMergeOnlyMatchingToken(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	token := f.deploy("MockERC20")
	f.tx(token, 0, nil, "mint", f.address(0), new(big.Int).Mul(eth, big.NewInt(100)))
	f.tx(token, 0, nil, "approve", f.book.address, new(big.Int).Mul(eth, big.NewInt(100)))
	f.tx(f.verifier, 0, nil, "setRoute", big.NewInt(31338), token.address, common.HexToAddress("0x1234"), token.address)
	ss, tt := f.syntheticBatchOrders(1, f.address(9))
	expected := new(big.Int)
	for i := 0; i < 2; i++ {
		r := f.tx(f.book, 0, nil, "createOrderERC20", token.address, eth, big.NewInt(31338), common.BytesToHash(f.address(10).Bytes()), f.deadline(), big.NewInt(int64(500+i)))
		id, o := f.orderLocked(r)
		s := f.statement(id, o, 2, f.address(9), common.BigToHash(big.NewInt(int64(i+600))))
		s.SourceBlock = r.BlockNumber
		s.SourceBlockHash = r.BlockHash
		s.SourceTxHash = r.TxHash
		s.DestinationBlockHash = common.HexToHash("0x12")
		s.DestinationTxHash = common.HexToHash("0x13")
		s.DestinationTimestamp = new(big.Int).Sub(o.Terms.Deadline, big.NewInt(1))
		ss = append(ss, s)
		tt = append(tt, f.termsFor(o, f.address(9), s.FillRecordHash))
		expected.Add(expected, new(big.Int).Add(o.Terms.Amount, o.Terms.Fee))
	}
	p, tt, pf, _ := f.makeBatch(ss, tt, 0, 1, 2, 3)
	r := f.tx(f.book, 0, nil, "settleBatch", p.Statements, tt, pf)
	if f.call(token, "balanceOf", f.address(9))[0].(*big.Int).Cmp(expected) != 0 {
		t.Fatal("wrong ERC20 reimbursement")
	}
	count := 0
	for _, l := range r.Logs {
		if l.Address == token.address && l.Topics[0] == token.abi.Events["Transfer"].ID {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("two same-token reimbursements used %d transfers", count)
	}
}

func TestBatchOnePairingForAllLeaves(t *testing.T) {
	var mu sync.Mutex
	counts := map[common.Hash]map[common.Address]int{}
	var current common.Hash
	tracers.LiveDirectory.Register("dualpath-batch-pairing", func(json.RawMessage) (*tracing.Hooks, error) {
		return &tracing.Hooks{
			OnTxStart: func(_ *tracing.VMContext, tx *types.Transaction, _ common.Address) {
				mu.Lock()
				defer mu.Unlock()
				current = tx.Hash()
				counts[current] = map[common.Address]int{}
			},
			OnEnter: func(_ int, _ byte, _ common.Address, to common.Address, input []byte, _ uint64, _ *big.Int) {
				mu.Lock()
				defer mu.Unlock()
				if current == (common.Hash{}) {
					return
				}
				counts[current][to]++
				if to == common.BigToAddress(big.NewInt(15)) && len(input) != 768 {
					t.Errorf("pairing payload %d bytes", len(input))
				}
			},
			OnTxEnd: func(_ *types.Receipt, _ error) { mu.Lock(); current = common.Hash{}; mu.Unlock() },
		}, nil
	})
	f := accountableFixtureWithFault(t, 6, 4, 1, func(_ *node.Config, c *ethconfig.Config) { c.VMTrace = "dualpath-batch-pairing" })
	ss, tt := f.syntheticBatchOrders(8, f.address(7))
	p, tt, pf, _ := f.makeBatch(ss, tt, 0, 1, 2, 3, 4)
	r := f.tx(f.book, 0, nil, "settleBatch", p.Statements, tt, pf)
	mu.Lock()
	defer mu.Unlock()
	if counts[r.TxHash][common.BigToAddress(big.NewInt(15))] != 1 || counts[r.TxHash][common.BigToAddress(big.NewInt(16))] != 2 || counts[r.TxHash][common.BigToAddress(big.NewInt(17))] != 0 {
		t.Fatal("batch did not share one min-sig verification")
	}
}
