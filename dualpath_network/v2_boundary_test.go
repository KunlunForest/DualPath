//go:build integration

package main

// Regression tests for fabricated escrow and wrong epoch authorization.
// False destination facts certified by a compromised quorum remain outside
// these guards; the committee is not a target-chain light client.

import (
	"context"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// attempt sends a transaction and returns the error instead of failing the test, so a
// probe can assert that a call is rejected *and* report why.
func (f *committeeEVM) attempt(c *evmContract, key int, value *big.Int, method string, args ...interface{}) error {
	f.t.Helper()
	tx, err := c.bound.Transact(f.opts(key, value), method, args...)
	if err != nil {
		return err
	}
	f.backend.Commit()
	r, err := f.backend.Client().TransactionReceipt(context.Background(), tx.Hash())
	if err != nil {
		return err
	}
	if r.Status != 1 {
		return fmt.Errorf("reverted in block %d (gas %d)", r.BlockNumber, r.GasUsed)
	}
	return nil
}

func (f *committeeEVM) balanceOf(a common.Address) *big.Int {
	f.t.Helper()
	b, err := f.backend.Client().BalanceAt(context.Background(), a, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

// settlementStatement binds a settlement certificate to the terms and to the four
// non-zero anchors the verifier requires. For a fabricated order the anchors are
// whatever the submitter has; the contract only checks that they are non-zero.
func (f *committeeEVM) settlementStatement(id [32]byte, epoch *big.Int, t OrderTerms, anchors [4]common.Hash) CertificateStatement {
	commitment := f.call(f.verifier, "commitmentOf", id, t)[0].([32]byte)
	s := newStatement(epoch, id, commitment, 2, t)
	s.SourceBlock = big.NewInt(1)
	s.SourceBlockHash = anchors[0]
	s.SourceTxHash = anchors[1]
	s.SourceLogIndex = new(big.Int)
	s.DestinationBlock = big.NewInt(2)
	s.DestinationBlockHash = anchors[2]
	s.DestinationTxHash = anchors[3]
	s.DestinationLogIndex = new(big.Int)
	s.DestinationTimestamp = new(big.Int).Sub(t.Deadline, big.NewInt(1))
	return s
}

// refundStatementFixed builds a certified no-fill statement anchored past the deadline.
func (f *committeeEVM) refundStatementFixed(id [32]byte, epoch *big.Int, t OrderTerms, anchors [4]common.Hash) CertificateStatement {
	commitment := f.call(f.verifier, "commitmentOf", id, t)[0].([32]byte)
	s := newStatement(epoch, id, commitment, 3, t)
	s.SourceBlock = big.NewInt(1)
	s.SourceBlockHash = anchors[0]
	s.SourceTxHash = anchors[1]
	s.SourceLogIndex = new(big.Int)
	s.DestinationBlock = big.NewInt(2)
	s.DestinationBlockHash = anchors[2]
	s.DestinationLogIndex = new(big.Int)
	s.DestinationTimestamp = new(big.Int).Add(t.Deadline, big.NewInt(1))
	return s
}

// settleOrder submits a settlement certificate built from the terms it carries.
func (f *committeeEVM) settleOrder(id common.Hash, ctx orderContext, evidenceLink int) error {
	f.t.Helper()
	terms := f.termsFor(ctx, f.address(evidenceLink), common.HexToHash("0xbb"))
	s := f.statement(id, ctx, 2, f.address(evidenceLink), common.HexToHash("0xbb"))
	s.SourceBlock = big.NewInt(1)
	s.SourceBlockHash = common.HexToHash("0xaa")
	s.SourceTxHash = common.HexToHash("0xab")
	s.DestinationBlock = big.NewInt(2)
	s.DestinationBlockHash = common.HexToHash("0xac")
	s.DestinationTxHash = common.HexToHash("0xad")
	s.DestinationTimestamp = ctx.Terms.Deadline
	return f.attempt(f.book, 0, nil, "settleOrder", id, terms, f.encode(f.proof(s, terms, 0, 0, 1, 2, 3)))
}

func TestV2RejectsFabricatedEscrowAndZeroValueCertificate(t *testing.T) {
	for _, zero := range []bool{false, true} {
		t.Run(fmt.Sprint(zero), func(t *testing.T) {
			f := accountableFixture(t, 4, 3)
			base, order := f.createOrder()
			beforeBook := f.balanceOf(f.book.address)
			beforeCount := f.openOrders(order.Epoch)
			attacker := f.address(8)
			beforeAttacker := f.balanceOf(attacker)
			fake := f.termsFor(order, attacker, testFillRecord)
			fake.Salt = big.NewInt(999999)
			if zero {
				fake.Amount = new(big.Int)
				fake.Fee = new(big.Int)
			}
			id := f.call(f.book, "deriveId", fake)[0].([32]byte)
			anchors := [4]common.Hash{common.HexToHash("0x1"), common.HexToHash("0x2"), common.HexToHash("0x3"), common.HexToHash("0x4")}
			statement := f.settlementStatement(id, order.Epoch, fake, anchors)
			// All four members sign: source escrow existence is enforced even
			// when cryptographic quorum verification would otherwise succeed.
			proof := f.encode(f.proof(statement, fake, 1, 0, 1, 2, 3))
			f.reject(f.book, 0, nil, "settleOrder", id, fake, proof)
			if f.balanceOf(f.book.address).Cmp(beforeBook) != 0 || f.balanceOf(attacker).Cmp(beforeAttacker) != 0 || f.openOrders(order.Epoch).Cmp(beforeCount) != 0 {
				t.Fatal("forgery changed funds or liability")
			}
			if f.call(f.book, "isSpent", id)[0].(bool) {
				t.Fatal("forgery created tombstone")
			}
			terms := f.termsFor(order, f.address(9), testFillRecord)
			valid := settlement(base, order)
			f.tx(f.book, 0, nil, "settleOrder", valid.OrderId, terms, f.encode(f.proof(valid, terms, 1, 0, 1, 2, 3)))
			if f.openOrders(order.Epoch).Sign() != 0 {
				t.Fatal("real order stranded")
			}
		})
	}
}

func TestV2RejectsWrongCreationEpoch(t *testing.T) {
	f := accountableFixture(t, 4, 3)
	base, order := f.createOrder()
	terms := f.termsFor(order, f.address(9), testFillRecord)
	f.tx(f.registry, 0, nil, "createEpoch", f.members, uint16(3), uint16(1), common.HexToHash("0xabc"))
	original := settlement(base, order)
	wrong := original
	wrong.Epoch = big.NewInt(2)
	f.reject(f.book, 0, nil, "settleOrder", wrong.OrderId, terms, f.encode(f.proof(wrong, terms, 1, 0, 1, 2, 3)))
	if f.openOrders(big.NewInt(1)).Cmp(big.NewInt(1)) != 0 || f.openOrders(big.NewInt(2)).Sign() != 0 {
		t.Fatal("wrong epoch altered liability")
	}
	f.tx(f.book, 0, nil, "settleOrder", original.OrderId, terms, f.encode(f.proof(original, terms, 1, 0, 1, 2, 3)))
}

func TestV2DuplicateCreationAndPermanentTombstone(t *testing.T) {
	f := accountableFixture(t, 4, 3)
	// Pin the fee: changing tx.gasprice would otherwise change the terms/id.
	f.tx(f.book, 0, nil, "setGasFloorParams", big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(12), big.NewInt(36))
	base, order := f.createOrder()
	o := order.Terms
	value := new(big.Int).Add(o.Amount, o.Fee)
	f.reject(f.book, 0, value, "createOrderETH", o.Chain, o.Recipient, o.Deadline, o.Salt)
	if f.openOrders(order.Epoch).Cmp(big.NewInt(1)) != 0 {
		t.Fatal("duplicate inflated liability")
	}
	terms := f.termsFor(order, f.address(9), testFillRecord)
	statement := settlement(base, order)
	proof := f.encode(f.proof(statement, terms, 1, 0, 1, 2, 3))
	f.tx(f.book, 0, nil, "settleOrder", statement.OrderId, terms, proof)
	f.reject(f.book, 0, nil, "settleOrder", statement.OrderId, terms, proof)
	f.reject(f.book, 0, value, "createOrderETH", o.Chain, o.Recipient, o.Deadline, o.Salt)
	id := new(big.Int).SetBytes(statement.OrderId[:])
	word := f.call(f.book, "spentWord", new(big.Int).Rsh(new(big.Int).Set(id), 8))[0].(*big.Int)
	if word.Bit(int(id.Uint64()&255)) != 1 || f.call(f.book, "pendingEpoch", statement.OrderId)[0].(*big.Int).Sign() != 0 {
		t.Fatal("tombstone view mismatch")
	}
}

func TestV2NoOnChainSolverPenalty(t *testing.T) {
	const n, q = 4, 3
	f := accountableFixture(t, n, q)
	deadline := f.deadline()
	chain := big.NewInt(31338)
	recipient := common.BytesToHash(f.address(n + 2).Bytes())
	solver, user := f.address(n+1), f.address(0)

	read := func() (stake, reputation, capacity *big.Int) {
		return f.call(f.solvers, "getSolverStake", solver)[0].(*big.Int),
			f.call(f.solvers, "getReputation", solver)[0].(*big.Int),
			f.call(f.solvers, "getSolverCapacity", solver, chain)[0].(*big.Int)
	}
	stake0, rep0, cap0 := read()

	// --- order A: filled and settled -------------------------------------------------
	createA := f.tx(f.book, 0, eth, "createOrderETH", chain, recipient, deadline, big.NewInt(1))
	idA, ctxA := f.orderLocked(createA)
	fillA := committedFixtureFill(f, createA, n+1)
	termsA := f.termsFor(ctxA, solver, common.HexToHash("0xbb"))
	sA := f.statement(idA, ctxA, 2, solver, common.HexToHash("0xbb"))
	sA.SourceBlock = createA.BlockNumber
	sA.SourceBlockHash = createA.BlockHash
	sA.SourceTxHash = createA.TxHash
	sA.DestinationBlock = fillA.BlockNumber
	sA.DestinationBlockHash = fillA.BlockHash
	sA.DestinationTxHash = fillA.TxHash
	sA.DestinationTimestamp = ctxA.Terms.Deadline
	f.tx(f.book, 0, nil, "settleOrder", idA, termsA, f.encode(f.proof(sA, termsA, 0, 0, 1, 2, 3)))

	// --- order B: never filled, refunded after the deadline --------------------------
	createB := f.tx(f.book, 0, eth, "createOrderETH", chain, recipient, deadline, big.NewInt(2))
	idB, ctxB := f.orderLocked(createB)
	if err := f.backend.AdjustTime(1801 * time.Second); err != nil {
		t.Fatal(err)
	}
	refundTerms := f.termsFor(ctxB, user, [32]byte{})
	refundProof := f.encode(f.proof(
		f.refundStatementFixed(idB, ctxB.Epoch, refundTerms, [4]common.Hash{createB.BlockHash, createB.TxHash, createB.BlockHash, [32]byte{}}),
		refundTerms, 0, 0, 1, 2))
	f.tx(f.book, 0, nil, "refundCertified", idB, refundTerms, refundProof)

	stake1, rep1, cap1 := read()
	t.Logf("FINDING: stake %s->%s, reputation %s->%s, capacity(ch %s) %s->%s after one settlement and one certified refund",
		stake0, stake1, rep0, rep1, chain, cap0, cap1)
	if stake1.Cmp(stake0) != 0 || rep1.Cmp(rep0) != 0 || cap1.Cmp(cap0) != 0 {
		t.Fatal("the stateless path changed solver registry state; update the finding")
	}
}

func TestV2RefundCannotInventEscrowOrSwitchEpoch(t *testing.T) {
	f := accountableFixture(t, 4, 3)
	base, order := f.createOrder()
	terms := f.termsFor(order, order.Terms.User, [32]byte{})
	if err := f.backend.AdjustTime(1801 * time.Second); err != nil {
		t.Fatal(err)
	}
	original := refundStatement(base, order)
	fakeTerms := terms
	fakeTerms.Salt = big.NewInt(999999)
	fake := original
	fake.OrderId = f.call(f.book, "deriveId", fakeTerms)[0].([32]byte)
	fake.OrderCommitment = f.call(f.verifier, "commitmentOf", fake.OrderId, fakeTerms)[0].([32]byte)
	f.reject(f.book, 0, nil, "refundCertified", fake.OrderId, fakeTerms, f.encode(f.proof(fake, fakeTerms, 1, 0, 1, 2)))
	f.tx(f.registry, 0, nil, "createEpoch", f.members, uint16(3), uint16(1), common.HexToHash("0xabc"))
	wrong := original
	wrong.Epoch = big.NewInt(2)
	f.reject(f.book, 0, nil, "refundCertified", wrong.OrderId, terms, f.encode(f.proof(wrong, terms, 1, 0, 1, 2)))
	if f.openOrders(big.NewInt(1)).Cmp(big.NewInt(1)) != 0 || f.openOrders(big.NewInt(2)).Sign() != 0 {
		t.Fatal("refund attack changed epoch liability")
	}
	valid := f.encode(f.proof(original, terms, 1, 0, 1, 2))
	f.tx(f.book, 0, nil, "refundCertified", original.OrderId, terms, valid)
	f.reject(f.book, 0, nil, "refundCertified", original.OrderId, terms, valid)
	settled := settlement(base, order)
	settledTerms := f.termsFor(order, f.address(9), testFillRecord)
	f.reject(f.book, 0, nil, "settleOrder", settled.OrderId, settledTerms, f.encode(f.proof(settled, settledTerms, 1, 0, 1, 2, 3)))
	if f.openOrders(big.NewInt(1)).Sign() != 0 || !f.call(f.book, "isSpent", original.OrderId)[0].(bool) {
		t.Fatal("refund did not preserve terminal state")
	}
}
