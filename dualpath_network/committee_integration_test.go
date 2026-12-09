//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
)

// Runs real compiled Solidity on Geth's Prague-enabled EVM. These tests validate
// certificate cryptography and the stateless order rules: terms travel in calldata,
// the id is re-derived from them, and one spent bit is the only per-order state.
// Observer tests independently cover the chain evidence predicate (the verifier is
// intentionally not a light client).
type evmContract struct {
	address common.Address
	abi     abi.ABI
	bound   *bind.BoundContract
}

// testFillRecord stands in for the destination-chain fill record hash.
var testFillRecord = common.HexToHash("0x1111")

func TestMissingBLSPrecompilesFailClosed(t *testing.T) {
	f := newCommitteeEVM(t)
	f.backend.Close()
	alloc := types.GenesisAlloc{f.address(0): {Balance: new(big.Int).Mul(eth, big.NewInt(100))}}
	f.backend = simulated.NewBackend(alloc, func(_ *node.Config, c *ethconfig.Config) {
		copy := *params.AllDevChainProtocolChanges
		copy.PragueTime = nil
		copy.OsakaTime = nil
		c.Genesis.Config = &copy
	})
	t.Cleanup(func() { f.backend.Close() })
	h := f.deploy("BLSVectorHarness")
	ikm := bytes.Repeat([]byte{4}, 32)
	pk, _ := bls.PublicKey(ikm)
	encodedPK, _ := bls.PublicKeyEIP(pk)
	sig, _ := bls.Sign(ikm, []byte("test"))
	encodedSig, _ := bls.SignatureEIP(sig)
	var out []interface{}
	err := h.bound.Call(&bind.CallOpts{}, &out, "verify", encodedPK, []byte("test"), encodedSig, false)
	if err == nil {
		t.Fatal("empty precompile STATICCALL accepted")
	}
}

func TestCommitteeRejectsInvalidPoPAndDuplicateKeys(t *testing.T) {
	f := newCommitteeEVM(t)
	r := f.deploy("CommitteeRegistry", eth, big.NewInt(3600))
	ikm := bytes.Repeat([]byte{6}, 32)
	pk, _ := bls.PublicKey(ikm)
	key, _ := bls.PublicKeyEIP(pk)
	pop, _ := bls.Possession(ikm)
	popEIP, _ := bls.SignatureEIP(pop)
	otherPoP, _ := bls.Possession(bytes.Repeat([]byte{7}, 32))
	invalidPoP, _ := bls.SignatureEIP(otherPoP)
	for _, identity := range []int{1, 2} {
		digest := f.call(r, "registrationDigest", f.address(identity), key)[0].([32]byte)
		binding, _ := bls.Sign(ikm, digest[:])
		bindingEIP, _ := bls.SignatureEIP(binding)
		f.reject(r, identity, eth, "register", key, invalidPoP, bindingEIP)
		f.tx(r, identity, eth, "register", key, popEIP, bindingEIP)
	}
	f.reject(r, 0, nil, "createEpoch", []common.Address{f.address(1), f.address(2)}, uint16(2), uint16(0), common.HexToHash("0xabc"))
}

type committeeEVM struct {
	t                                          *testing.T
	backend                                    *simulated.Backend
	keys                                       []*ecdsa.PrivateKey
	ikms                                       [][]byte
	registry, verifier, manager, book, solvers *evmContract
	members                                    []common.Address
	epoch                                      *big.Int
	epochCreateGas                             uint64
}

// orderContext is the local stand-in for the removed OrderBook.getOrder: the terms
// come from the OrderLocked event, exactly like a node rebuilds them.
type orderContext struct {
	Terms OrderTerms
	Epoch *big.Int
}

var eth = big.NewInt(1_000_000_000_000_000_000)

func newCommitteeEVM(t *testing.T) *committeeEVM {
	t.Helper()
	f := &committeeEVM{t: t}
	alloc := types.GenesisAlloc{}
	for i := 1; i <= 11; i++ {
		key, e := crypto.ToECDSA(common.LeftPadBytes(big.NewInt(int64(i)).Bytes(), 32))
		if e != nil {
			t.Fatal(e)
		}
		f.keys = append(f.keys, key)
		alloc[crypto.PubkeyToAddress(key.PublicKey)] = types.Account{Balance: new(big.Int).Mul(eth, big.NewInt(1000))}
	}
	f.backend = simulated.NewBackend(alloc, simulated.WithBlockGasLimit(30_000_000))
	t.Cleanup(func() { f.backend.Close() })
	return f
}
func (f *committeeEVM) address(key int) common.Address {
	return crypto.PubkeyToAddress(f.keys[key].PublicKey)
}
func (f *committeeEVM) opts(key int, value *big.Int) *bind.TransactOpts {
	chainID, e := f.backend.Client().ChainID(context.Background())
	if e != nil {
		f.t.Fatal(e)
	}
	opts, e := bind.NewKeyedTransactorWithChainID(f.keys[key], chainID)
	if e != nil {
		f.t.Fatal(e)
	}
	opts.Value = value
	opts.Context = context.Background()
	return opts
}
func (f *committeeEVM) artifact(name string) (abi.ABI, []byte) {
	artifactRoot := os.Getenv("DUALPATH_TEST_ARTIFACT_ROOT")
	if artifactRoot == "" {
		artifactRoot = ".."
	}
	path := filepath.Join(artifactRoot, "sourcechain", "out", name+".sol", name+".json")
	raw, e := os.ReadFile(path)
	if e != nil {
		f.t.Fatalf("build Solidity artifacts first: %v", e)
	}
	var artifact struct {
		ABI      json.RawMessage `json:"abi"`
		Bytecode struct {
			Object string `json:"object"`
		} `json:"bytecode"`
	}
	if e = json.Unmarshal(raw, &artifact); e != nil {
		f.t.Fatal(e)
	}
	a, e := abi.JSON(bytes.NewReader(artifact.ABI))
	if e != nil {
		f.t.Fatal(e)
	}
	return a, common.FromHex(artifact.Bytecode.Object)
}
func (f *committeeEVM) deploy(name string, args ...interface{}) *evmContract {
	f.t.Helper()
	a, code := f.artifact(name)
	address, tx, bound, e := bind.DeployContract(f.opts(0, nil), a, code, f.backend.Client(), args...)
	if e != nil {
		f.t.Fatalf("deploy %s: %v", name, e)
	}
	f.mined(tx)
	return &evmContract{address, a, bound}
}
func (f *committeeEVM) mined(tx *types.Transaction) *types.Receipt {
	f.t.Helper()
	f.backend.Commit()
	r, e := f.backend.Client().TransactionReceipt(context.Background(), tx.Hash())
	if e != nil || r == nil || r.Status != 1 {
		f.t.Fatalf("transaction failed: %v, receipt=%v", e, r)
	}
	return r
}
func (f *committeeEVM) tx(c *evmContract, key int, value *big.Int, method string, args ...interface{}) *types.Receipt {
	f.t.Helper()
	tx, e := c.bound.Transact(f.opts(key, value), method, args...)
	if e != nil {
		f.t.Fatalf("%s: %v", method, e)
	}
	return f.mined(tx)
}
func (f *committeeEVM) reject(c *evmContract, key int, value *big.Int, method string, args ...interface{}) {
	f.t.Helper()
	_, e := c.bound.Transact(f.opts(key, value), method, args...)
	if e == nil {
		f.t.Fatalf("%s unexpectedly accepted", method)
	}
}
func (f *committeeEVM) call(c *evmContract, method string, args ...interface{}) []interface{} {
	f.t.Helper()
	var out []interface{}
	if e := c.bound.Call(&bind.CallOpts{Context: context.Background()}, &out, method, args...); e != nil {
		f.t.Fatalf("call %s: %v", method, e)
	}
	return out
}
func (f *committeeEVM) setup() {
	f.registry = f.deploy("CommitteeRegistry", eth, big.NewInt(3600))
	f.verifier = f.deploy("AccountableVerifier", f.registry.address)
	f.manager = f.deploy("AccountabilityManager", f.verifier.address)
	f.tx(f.registry, 0, nil, "bind", f.verifier.address, f.manager.address)
	for i := 0; i < 8; i++ {
		ikm := bytes.Repeat([]byte{byte(41 + i)}, 32)
		pk, e := bls.PublicKey(ikm)
		if e != nil {
			f.t.Fatal(e)
		}
		encoded, _ := bls.PublicKeyEIP(pk)
		pop, _ := bls.Possession(ikm)
		popEIP, _ := bls.SignatureEIP(pop)
		who := f.address(i + 1)
		digest := f.call(f.registry, "registrationDigest", who, encoded)[0].([32]byte)
		binding, _ := bls.Sign(ikm, digest[:])
		bindingEIP, _ := bls.SignatureEIP(binding)
		f.tx(f.registry, i+1, eth, "register", encoded, popEIP, bindingEIP)
		f.ikms = append(f.ikms, ikm)
		f.members = append(f.members, who)
	}
	f.tx(f.registry, 0, nil, "createEpoch", f.members[:4], uint16(3), uint16(1), common.HexToHash("0xabc"))
	f.epoch = big.NewInt(1)
	f.solvers = f.deploy("SolverRegistry", big.NewInt(1000), big.NewInt(3600), big.NewInt(10))
	f.book = f.deploy("OrderBook", f.verifier.address, big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(1))
	f.tx(f.solvers, 0, nil, "setOrderBook", f.book.address)
	f.tx(f.verifier, 0, nil, "bindOrderBook", f.book.address)
	f.tx(f.verifier, 0, nil, "setRoute", big.NewInt(31338), common.Address{}, common.HexToAddress("0x1234"), common.Address{})
	f.tx(f.solvers, 9, new(big.Int).Mul(eth, big.NewInt(10)), "register", []*big.Int{big.NewInt(31338)}, []*big.Int{new(big.Int).Mul(eth, big.NewInt(100))})
}

// orderLocked reads the authoritative terms back out of the OrderLocked event, the
// same way the node's observer does.
func (f *committeeEVM) orderLocked(r *types.Receipt) (common.Hash, orderContext) {
	f.t.Helper()
	var log *types.Log
	for _, l := range r.Logs {
		if l.Address == f.book.address && len(l.Topics) == 3 && l.Topics[0] == f.book.abi.Events["OrderLocked"].ID {
			log = l
			break
		}
	}
	if log == nil {
		f.t.Fatal("missing lock event")
	}
	fields := map[string]interface{}{}
	if e := f.book.abi.UnpackIntoMap(fields, "OrderLocked", log.Data); e != nil {
		f.t.Fatalf("unpack OrderLocked: %v", e)
	}
	terms := OrderTerms{
		User:      common.BytesToAddress(log.Topics[2].Bytes()),
		Salt:      fields["salt"].(*big.Int),
		Token:     fields["token"].(common.Address),
		Amount:    fields["amount"].(*big.Int),
		Fee:       fields["fee"].(*big.Int),
		Chain:     fields["destinationChainId"].(*big.Int),
		Recipient: fields["recipient"].([32]byte),
		Deadline:  fields["deadline"].(*big.Int),
	}
	return log.Topics[1], orderContext{Terms: terms, Epoch: fields["epoch"].(*big.Int)}
}

// createOrder creates one order and returns the assignment statement skeleton plus
// the commit statement skeleton, both bound to their source-chain event.
func (f *committeeEVM) createOrder() (CertificateStatement, orderContext) {
	return f.createOrderSalt(big.NewInt(1))
}
func (f *committeeEVM) createOrderSalt(salt *big.Int) (CertificateStatement, orderContext) {
	h, e := f.backend.Client().HeaderByNumber(context.Background(), nil)
	if e != nil {
		f.t.Fatal(e)
	}
	deadline := new(big.Int).SetUint64(h.Time + 1800)
	recipient := common.BytesToHash(f.address(10).Bytes())
	r := f.tx(f.book, 0, eth, "createOrderETH", big.NewInt(31338), recipient, deadline, salt)
	orderID, o := f.orderLocked(r)
	s := f.statement(orderID, o, 1, f.address(9), [32]byte{})
	s.SourceBlock = r.BlockNumber
	s.SourceBlockHash = r.BlockHash
	s.SourceTxHash = r.TxHash
	for _, l := range r.Logs {
		if l.Address == f.book.address && l.Topics[0] == f.book.abi.Events["OrderLocked"].ID {
			s.SourceLogIndex = new(big.Int).SetUint64(uint64(l.Index))
		}
	}
	return s, o
}

// statement binds terms to a certificate statement through the on-chain commitment.
// The commitment hashes the order id, so the id must be known first.
func (f *committeeEVM) statement(id common.Hash, o orderContext, kind uint8, beneficiary common.Address, fill common.Hash) CertificateStatement {
	t := f.termsFor(o, beneficiary, fill)
	commitment := f.call(f.verifier, "commitmentOf", id, t)[0].([32]byte)
	return newStatement(o.Epoch, id, commitment, kind, t)
}

// termsFor rebuilds the calldata terms of a certificate (same order, per-certificate half).
func (f *committeeEVM) termsFor(o orderContext, beneficiary common.Address, fill common.Hash) OrderTerms {
	t := o.Terms
	t.Beneficiary = beneficiary
	t.FillRecordHash = fill
	return t
}

func (f *committeeEVM) proof(s CertificateStatement, t OrderTerms, scheme uint8, indices ...int) CommitteeProof {
	digest := f.call(f.verifier, "certificateDigest", s, t)[0].([32]byte)
	p := CommitteeProof{Statement: s, Scheme: scheme, SignerBitmap: new(big.Int)}
	var signatures [][]byte
	for _, index := range indices {
		p.SignerBitmap.SetBit(p.SignerBitmap, index, 1)
		var sig []byte
		var e error
		if scheme == 1 {
			sig, e = bls.Sign(f.ikms[index], digest[:])
		} else {
			sig, e = crypto.Sign(digest[:], f.keys[index+1])
		}
		if e != nil {
			f.t.Fatal(e)
		}
		signatures = append(signatures, sig)
	}
	if scheme == 1 {
		aggregate, e := bls.Aggregate(signatures)
		if e != nil {
			f.t.Fatal(e)
		}
		p.Signature, e = bls.SignatureEIP(aggregate)
		if e != nil {
			f.t.Fatal(e)
		}
	} else {
		p.Signature = bytes.Join(signatures, nil)
	}
	return p
}
func (f *committeeEVM) encode(p CommitteeProof) []byte {
	encoded, e := f.verifier.abi.Methods["verifyShares"].Inputs[:1].Pack(p)
	if e != nil {
		f.t.Fatal(e)
	}
	return encoded
}

// settlement turns the order skeleton into a settlement statement anchored on the
// destination chain, with the fill record the payer will submit.
func settlement(s CertificateStatement, o orderContext) CertificateStatement {
	s.Kind = 2
	s.FillRecordHash = testFillRecord
	s.DestinationBlock = big.NewInt(123)
	s.DestinationBlockHash = common.HexToHash("0x2222")
	s.DestinationTxHash = common.HexToHash("0x3333")
	s.DestinationTimestamp = new(big.Int).Sub(o.Terms.Deadline, big.NewInt(1))
	return s
}

// refundStatement turns the order skeleton into a certified no-fill statement.
func refundStatement(s CertificateStatement, o orderContext) CertificateStatement {
	s.Kind = 3
	s.Beneficiary = o.Terms.User
	s.FillRecordHash = [32]byte{}
	s.DestinationBlock = big.NewInt(999)
	s.DestinationBlockHash = common.HexToHash("0x4444")
	s.DestinationTxHash = [32]byte{}
	s.DestinationTimestamp = new(big.Int).Add(o.Terms.Deadline, big.NewInt(1))
	return s
}

// openOrders reports the epoch liability counter, the replacement for the removed
// per-order `closed` flag.
func (f *committeeEVM) openOrders(epoch *big.Int) *big.Int {
	return f.call(f.registry, "epoch", epoch)[4].(*big.Int)
}

func TestBLSPrecompileVectors(t *testing.T) {
	f := newCommitteeEVM(t)
	h := f.deploy("BLSVectorHarness")
	ikm := bytes.Repeat([]byte{42}, 32)
	pk, _ := bls.PublicKey(ikm)
	pkEIP, _ := bls.PublicKeyEIP(pk)
	if got := f.call(h, "compress", pkEIP)[0].([]byte); !bytes.Equal(got, pk) {
		t.Fatal("Solidity/blst public key compression mismatch")
	}
	for _, message := range [][]byte{{}, []byte("DualPath certificate"), bytes.Repeat([]byte{7}, 512)} {
		sig, _ := bls.Sign(ikm, message)
		encoded, _ := bls.SignatureEIP(sig)
		if !f.call(h, "verify", pkEIP, message, encoded, false)[0].(bool) {
			t.Fatal("blst/EIP-2537 mismatch")
		}
		if f.call(h, "verify", pkEIP, append(append([]byte{}, message...), 1), encoded, false)[0].(bool) {
			t.Fatal("modified message accepted")
		}
	}
	pop, _ := bls.Possession(ikm)
	encoded, _ := bls.SignatureEIP(pop)
	if !f.call(h, "verify", pkEIP, pk, encoded, true)[0].(bool) {
		t.Fatal("standard PoP rejected")
	}
	if f.call(h, "verify", pkEIP, pk, encoded, false)[0].(bool) {
		t.Fatal("PoP reused as certificate")
	}
	if f.call(h, "verify", make([]byte, 256), pk, encoded, true)[0].(bool) {
		t.Fatal("infinity public key accepted")
	}
}

// A settlement without an on-chain election must clear the raised quorum q+1.
func TestSettlementRequiresRaisedQuorum(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	base, o := f.createOrder()
	s := settlement(base, o)
	terms := f.termsFor(o, f.address(9), testFillRecord)
	if f.call(f.verifier, "verifyShares", f.proof(s, terms, 1, 0, 1, 2), big.NewInt(4), terms)[0].(bool) {
		t.Fatal("quorum reached with q signatures")
	}
	f.reject(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(f.proof(s, terms, 1, 0, 1, 2)))
	f.tx(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(f.proof(s, terms, 1, 0, 1, 2, 3)))
	if f.openOrders(f.epoch).Sign() != 0 {
		t.Fatal("epoch liability not closed")
	}
}

func TestCommitteeBLSAndECDSASettlement(t *testing.T) {
	for _, scheme := range []uint8{0, 1} {
		t.Run(map[uint8]string{0: "ECDSA", 1: "BLS"}[scheme], func(t *testing.T) {
			f := newCommitteeEVM(t)
			f.setup()
			base, o := f.createOrder()
			s := settlement(base, o)
			terms := f.termsFor(o, f.address(9), testFillRecord)
			p := f.proof(s, terms, scheme, 0, 1, 2, 3)
			before, _ := f.backend.Client().BalanceAt(context.Background(), s.Beneficiary, nil)
			receipt := f.tx(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(p))
			after, _ := f.backend.Client().BalanceAt(context.Background(), s.Beneficiary, nil)
			if after.Cmp(before) <= 0 {
				t.Fatal("solver not reimbursed")
			}
			if !f.call(f.book, "isSpent", s.OrderId)[0].(bool) {
				t.Fatal("terminal bit not set")
			}
			// Replay and settle-after-refund are both blocked by that one bit.
			f.reject(f.book, 0, nil, "settleOrder", s.OrderId, terms, f.encode(p))
			t.Logf("scheme=%d settleOrderGas=%d proofBytes=%d", scheme, receipt.GasUsed, len(f.encode(p)))
		})
	}
}

// Two creations of the same terms in one block stay distinct only through the salt.
func TestSameBlockIdenticalOrdersUseDistinctSalts(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	h, _ := f.backend.Client().HeaderByNumber(context.Background(), nil)
	recipient := common.BytesToHash(f.address(10).Bytes())
	deadline := new(big.Int).SetUint64(h.Time + 1800)
	nonce, e := f.backend.Client().PendingNonceAt(context.Background(), f.address(0))
	if e != nil {
		t.Fatal(e)
	}
	opts := f.opts(0, eth)
	opts.Nonce = new(big.Int).SetUint64(nonce)
	a, e := f.book.bound.Transact(opts, "createOrderETH", big.NewInt(31338), recipient, deadline, big.NewInt(1))
	if e != nil {
		t.Fatal(e)
	}
	opts = f.opts(0, eth)
	opts.Nonce = new(big.Int).SetUint64(nonce + 1)
	b, e := f.book.bound.Transact(opts, "createOrderETH", big.NewInt(31338), recipient, deadline, big.NewInt(2))
	if e != nil {
		t.Fatal(e)
	}
	f.backend.Commit()
	ra, e := f.backend.Client().TransactionReceipt(context.Background(), a.Hash())
	if e != nil {
		t.Fatal(e)
	}
	rb, e := f.backend.Client().TransactionReceipt(context.Background(), b.Hash())
	if e != nil {
		t.Fatal(e)
	}
	if ra.Status != 1 || rb.Status != 1 || ra.BlockHash != rb.BlockHash {
		t.Fatal("orders not executed in same block")
	}
	var ids []common.Hash
	for _, r := range []*types.Receipt{ra, rb} {
		for _, l := range r.Logs {
			if l.Address == f.book.address && l.Topics[0] == f.book.abi.Events["OrderLocked"].ID {
				ids = append(ids, l.Topics[1])
			}
		}
	}
	if len(ids) != 2 || ids[0] == ids[1] {
		t.Fatal("same-block orders collided on one id")
	}
}

// Any tampered term yields a different id, so the settlement cannot name this order.
func TestTamperedTermsCannotSettle(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	base, o := f.createOrder()
	s := settlement(base, o)
	terms := f.termsFor(o, f.address(9), testFillRecord)
	p := f.encode(f.proof(s, terms, 1, 0, 1, 2, 3))
	tampered := []func(*OrderTerms){
		func(x *OrderTerms) { x.Amount = new(big.Int).Add(x.Amount, big.NewInt(1)) },
		func(x *OrderTerms) { x.Fee = new(big.Int).Add(x.Fee, big.NewInt(1)) },
		func(x *OrderTerms) { x.Deadline = new(big.Int).Add(x.Deadline, big.NewInt(1)) },
		func(x *OrderTerms) { x.Salt = new(big.Int).Add(x.Salt, big.NewInt(1)) },
		func(x *OrderTerms) { x.Chain = big.NewInt(31339) },
		func(x *OrderTerms) { x.Recipient = common.HexToHash("0xdead") },
	}
	for i, change := range tampered {
		bad := terms
		change(&bad)
		if f.call(f.book, "deriveId", bad)[0].([32]byte) == common.Hash(s.OrderId) {
			t.Fatalf("case %d: tampered terms kept the order id", i)
		}
		f.reject(f.book, 0, nil, "settleOrder", s.OrderId, bad, p)
	}
	// The untampered terms still settle: the rejections above are the tampering, not a broken proof.
	f.tx(f.book, 0, nil, "settleOrder", s.OrderId, terms, p)
}

// A certificate issued for one order cannot be replayed onto another.
func TestCertificateBoundsOneOrder(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	baseA, oA := f.createOrderSalt(big.NewInt(1))
	baseB, oB := f.createOrderSalt(big.NewInt(2))
	sA := settlement(baseA, oA)
	tA := f.termsFor(oA, f.address(9), testFillRecord)
	proofA := f.encode(f.proof(sA, tA, 1, 0, 1, 2, 3))
	tB := f.termsFor(oB, f.address(9), testFillRecord)
	if baseA.OrderId == baseB.OrderId {
		t.Fatal("distinct salts produced the same order id")
	}
	f.reject(f.book, 0, nil, "settleOrder", sA.OrderId, tB, proofA)
	if f.call(f.book, "isSpent", sA.OrderId)[0].(bool) {
		t.Fatal("rejected settlement still marked the order spent")
	}
}

func TestCommitteeRejectsBadBitmapEpochAndBeneficiary(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	base, o := f.createOrder()
	terms := f.termsFor(o, f.address(9), [32]byte{})
	p := f.proof(base, terms, 1, 0, 1, 2)
	p.SignerBitmap.SetBit(p.SignerBitmap, 255, 1)
	if f.call(f.verifier, "verifyShares", p, big.NewInt(3), terms)[0].(bool) {
		t.Fatal("out-of-range bitmap accepted")
	}
	p = f.proof(base, terms, 1, 0, 1)
	if f.call(f.verifier, "verifyShares", p, big.NewInt(3), terms)[0].(bool) {
		t.Fatal("subquorum accepted")
	}
	selfSigned := base
	selfSigned.Beneficiary = f.members[0]
	selfTerms := terms
	selfTerms.Beneficiary = f.members[0]
	if f.call(f.verifier, "verifyShares", f.proof(selfSigned, selfTerms, 1, 0, 1, 2), big.NewInt(3), selfTerms)[0].(bool) {
		t.Fatal("beneficiary vote counted")
	}
	replayed := f.proof(base, terms, 1, 0, 1, 2)
	replayed.Statement.Epoch = big.NewInt(2)
	if f.call(f.verifier, "verifyShares", replayed, big.NewInt(3), terms)[0].(bool) {
		t.Fatal("epoch replay accepted")
	}
	f.reject(f.registry, 0, nil, "createEpoch", f.members[:4], uint16(2), uint16(1), common.HexToHash("0xabc"))
	f.reject(f.registry, 0, nil, "createEpoch", []common.Address{f.members[0], f.members[0], f.members[1], f.members[2]}, uint16(3), uint16(1), common.HexToHash("0xabc"))
}

func TestCommitteeEquivocationAndCheckpointUpdates(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	base, o := f.createOrder()
	s := settlement(base, o)
	ts := f.termsFor(o, f.address(9), testFillRecord)
	a := f.proof(s, ts, 1, 0, 1, 2)
	updated := s
	updated.DestinationBlockHash = common.HexToHash("0x7777")
	b := f.proof(updated, ts, 1, 0, 1, 2)
	f.reject(f.manager, 0, nil, "submitEquivocationEvidence", a, ts, b, ts)
	refund := refundStatement(base, o)
	tr := f.termsFor(o, o.Terms.User, [32]byte{})
	b = f.proof(refund, tr, 1, 1, 2, 3)
	f.tx(f.manager, 0, nil, "submitEquivocationEvidence", a, ts, b, tr)
	if f.call(f.registry, "stake", f.members[0])[0].(*big.Int).Cmp(eth) != 0 {
		t.Fatal("non-intersecting signer slashed")
	}
	if f.call(f.registry, "stake", f.members[1])[0].(*big.Int).Sign() != 0 {
		t.Fatal("equivocator not slashed")
	}
	credit := new(big.Int).Set(f.call(f.registry, "credit", f.address(0))[0].(*big.Int))
	f.tx(f.manager, 0, nil, "submitEquivocationEvidence", b, tr, a, ts)
	if f.call(f.registry, "credit", f.address(0))[0].(*big.Int).Cmp(credit) != 0 {
		t.Fatal("reordered evidence paid twice")
	}
}

func TestCommitteeRetainsStakeAcrossRotationAndOpenOrders(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	base, o := f.createOrder()
	f.tx(f.registry, 0, nil, "createEpoch", f.members[4:], uint16(3), uint16(1), common.HexToHash("0xabc"))
	if e := f.backend.AdjustTime(3 * time.Hour); e != nil {
		t.Fatal(e)
	}
	f.backend.Commit()
	f.reject(f.registry, 1, nil, "withdraw")
	// The refund certificate closes the epoch-1 liability lock even after rotation.
	r := refundStatement(base, o)
	tr := f.termsFor(o, o.Terms.User, [32]byte{})
	f.tx(f.book, 0, nil, "refundCertified", r.OrderId, tr, f.encode(f.proof(r, tr, 1, 0, 1, 2)))
	if f.openOrders(big.NewInt(1)).Sign() != 0 {
		t.Fatal("refund left the epoch liability open")
	}
	// Refund and settlement are mutually exclusive through the same spent bit.
	settle := settlement(base, o)
	ts := f.termsFor(o, f.address(9), testFillRecord)
	f.reject(f.book, 0, nil, "settleOrder", settle.OrderId, ts, f.encode(f.proof(settle, ts, 1, 0, 1, 2)))
	f.reject(f.registry, 1, nil, "withdraw")
	if e := f.backend.AdjustTime(3601 * time.Second); e != nil {
		t.Fatal(e)
	}
	f.backend.Commit()
	f.tx(f.registry, 1, nil, "withdraw")
	if f.call(f.registry, "stake", f.members[0])[0].(*big.Int).Sign() != 0 {
		t.Fatal("released stake not withdrawn")
	}
}

// An order whose (token, chain) pair has no route cannot even be created: the
// verifier has no vault to settle into.
func TestUnconfiguredRouteRejected(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	h, _ := f.backend.Client().HeaderByNumber(context.Background(), nil)
	deadline := new(big.Int).SetUint64(h.Time + 1800)
	recipient := common.BytesToHash(f.address(10).Bytes())
	f.reject(f.book, 0, eth, "createOrderETH", big.NewInt(999), recipient, deadline, big.NewInt(1))
}

func TestRegistrationProofBoundToIdentity(t *testing.T) {
	f := newCommitteeEVM(t)
	r := f.deploy("CommitteeRegistry", eth, big.NewInt(3600))
	ikm := bytes.Repeat([]byte{9}, 32)
	pk, _ := bls.PublicKey(ikm)
	key, _ := bls.PublicKeyEIP(pk)
	pop, _ := bls.Possession(ikm)
	popEIP, _ := bls.SignatureEIP(pop)
	digest := f.call(r, "registrationDigest", f.address(1), key)[0].([32]byte)
	sig, _ := bls.Sign(ikm, digest[:])
	binding, _ := bls.SignatureEIP(sig)
	f.reject(r, 2, eth, "register", key, popEIP, binding)
	f.tx(r, 1, eth, "register", key, popEIP, binding)
}
