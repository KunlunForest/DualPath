package main

import (
	"context"
	_ "embed"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
)

// ========== Embedded ABIs ==========

//go:embed abi/OrderBook.abi
var orderBookABIBytes []byte

//go:embed abi/FillVault.abi
var fillVaultABIBytes []byte

//go:embed abi/SolverRegistry.abi
var solverRegistryABIBytes []byte

// =============================================================================
// OrderBook Contract
// =============================================================================

type OrderBookContract struct {
	address common.Address
	abi     abi.ABI
	client  *ethclient.Client
	chainID *big.Int
}

func NewOrderBook(addr string, client *ethclient.Client) (*OrderBookContract, error) {
	parsed, err := abi.JSON(strings.NewReader(string(orderBookABIBytes)))
	if err != nil {
		return nil, fmt.Errorf("parse OrderBook ABI: %w", err)
	}
	chainID, err := client.ChainID(context.Background())
	if err != nil {
		return nil, fmt.Errorf("get chain ID: %w", err)
	}
	return &OrderBookContract{address: common.HexToAddress(addr), abi: parsed, client: client, chainID: chainID}, nil
}

func (c *OrderBookContract) Address() common.Address { return c.address }
func (c *OrderBookContract) ABI() abi.ABI            { return c.abi }

// =============================================================================
// Stateless order terms
// =============================================================================

// OrderTerms mirrors CertificateV2.Terms field for field; the ABI encoder packs
// the struct in declaration order, so the order here is load-bearing.
//
// 2026-11-23 stateless revision: OrderBook no longer stores the order terms. They
// are rebuilt from the OrderLocked event and travel in the settlement/refund
// calldata; the contract re-derives the order id from them, so tampering with any
// field yields a different id and the call reverts.
type OrderTerms struct {
	User           common.Address
	Salt           *big.Int
	Token          common.Address
	Amount         *big.Int
	Fee            *big.Int
	Chain          *big.Int
	Recipient      [32]byte
	Deadline       *big.Int
	Beneficiary    common.Address
	FillRecordHash [32]byte
}

func parseBigDecimal(field, value string) (*big.Int, error) {
	if value == "" {
		value = "0"
	}
	parsed, ok := new(big.Int).SetString(value, 10)
	if !ok {
		return nil, fmt.Errorf("order %s is not a decimal integer: %q", field, value)
	}
	return parsed, nil
}

// TermsFromOrder rebuilds the calldata terms of a locally indexed order.
// beneficiary and fillRecord are the per-certificate half of the terms: pass the
// zero values for a refund or an assignment certificate.
func TermsFromOrder(o *StoredOrder, beneficiary common.Address, fillRecord [32]byte) (OrderTerms, error) {
	if o == nil {
		return OrderTerms{}, fmt.Errorf("missing order")
	}
	amount, err := parseBigDecimal("amount", o.Amount)
	if err != nil {
		return OrderTerms{}, err
	}
	fee, err := parseBigDecimal("fee", o.Fee)
	if err != nil {
		return OrderTerms{}, err
	}
	salt, err := parseBigDecimal("salt", o.Salt)
	if err != nil {
		return OrderTerms{}, err
	}
	return OrderTerms{
		User:           common.HexToAddress(o.User),
		Salt:           salt,
		Token:          common.HexToAddress(o.Token),
		Amount:         amount,
		Fee:            fee,
		Chain:          new(big.Int).SetUint64(o.DestinationChain),
		Recipient:      common.HexToHash(o.Recipient),
		Deadline:       big.NewInt(o.Timeout),
		Beneficiary:    beneficiary,
		FillRecordHash: fillRecord,
	}, nil
}

// IsSpent reports whether the order already reached a terminal state on chain
// (settled or refunded). This replaces the old getOrder().status probe.
func (c *OrderBookContract) IsSpent(orderID [32]byte) (bool, error) {
	data, err := c.abi.Pack("isSpent", orderID)
	if err != nil {
		return false, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return false, err
	}
	out, err := c.abi.Unpack("isSpent", result)
	if err != nil {
		return false, err
	}
	if len(out) != 1 {
		return false, fmt.Errorf("isSpent: unexpected output arity %d", len(out))
	}
	spent, ok := out[0].(bool)
	if !ok {
		return false, fmt.Errorf("isSpent: unexpected type %T", out[0])
	}
	return spent, nil
}

// SettleOrder submits a committee settlement certificate together with the order
// terms. Any address may submit it: the payout goes to terms.Beneficiary, which the
// certificate signs, so the submitter has no discretion over the destination.
func (c *OrderBookContract) SettleOrder(opts *bind.TransactOpts, orderID [32]byte, terms OrderTerms, proof []byte) (*types.Transaction, error) {
	data, err := c.abi.Pack("settleOrder", orderID, terms, proof)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// RefundCertified submits a certified no-fill certificate. The escrow can only go
// back to terms.User, so the owner check is a UX guard rather than a trust anchor.
func (c *OrderBookContract) RefundCertified(opts *bind.TransactOpts, orderID [32]byte, terms OrderTerms, proof []byte) (*types.Transaction, error) {
	data, err := c.abi.Pack("refundCertified", orderID, terms, proof)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// GetChainRiskParams queries on-chain risk level and average settlement time for a destination chain.
func (c *OrderBookContract) GetChainRiskParams(chainID uint64) (uint8, *big.Int, error) {
	data, err := c.abi.Pack("getChainRiskParams", big.NewInt(int64(chainID)))
	if err != nil {
		return 0, nil, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return 0, nil, err
	}
	var ret struct {
		RiskLevel         uint8
		AvgSettlementTime *big.Int
	}
	err = c.abi.UnpackIntoInterface(&ret, "getChainRiskParams", result)
	return ret.RiskLevel, ret.AvgSettlementTime, err
}

// CalculateFee calls the on-chain fee calculator.
func (c *OrderBookContract) CalculateFee(amount *big.Int, destinationChainID uint64) (*big.Int, error) {
	gp, gpErr := c.client.SuggestGasPrice(context.Background())
	if gpErr != nil || gp == nil {
		gp = big.NewInt(0)
	}
	data, err := c.abi.Pack("calculateFeeWithGasPrice", amount, big.NewInt(int64(destinationChainID)), gp)
	if err != nil {
		return nil, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return nil, err
	}
	var fee *big.Int
	err = c.abi.UnpackIntoInterface(&fee, "calculateFee", result)
	return fee, err
}

// ParseOrderLocked parses an OrderLocked event log.
//
// 2026-11-23 stateless revision: this event is the only record of the order terms,
// so it carries every field that settlement/refund calldata is rebuilt from.
func ParseOrderLocked(contractABI abi.ABI, log types.Log) (*OrderLockedEvent, error) {
	if log.Topics[0] != contractABI.Events["OrderLocked"].ID {
		return nil, fmt.Errorf("not OrderLocked event")
	}
	if len(log.Topics) < 3 {
		return nil, fmt.Errorf("insufficient topics")
	}
	fields := map[string]interface{}{}
	if err := contractABI.UnpackIntoMap(fields, "OrderLocked", log.Data); err != nil {
		return nil, err
	}
	event := &OrderLockedEvent{
		OrderID:  log.Topics[1].Hex(),
		User:     common.BytesToAddress(log.Topics[2].Bytes()).Hex(),
		BlockNum: log.BlockNumber,
		TxHash:   log.TxHash.Hex(),
		LogIndex: uint(log.Index),
	}
	event.Amount, _ = fields["amount"].(*big.Int)
	event.Fee, _ = fields["fee"].(*big.Int)
	if token, ok := fields["token"].(common.Address); ok {
		event.Token = token.Hex()
	}
	if recipient, ok := fields["recipient"].([32]byte); ok {
		event.Recipient = common.BytesToHash(recipient[:]).Hex()
	}
	if chain, ok := fields["destinationChainId"].(*big.Int); ok {
		event.DestinationChain = chain.Uint64()
	}
	if deadline, ok := fields["deadline"].(*big.Int); ok {
		event.Deadline = deadline.Uint64()
	}
	if epoch, ok := fields["epoch"].(*big.Int); ok {
		event.Epoch = epoch.Uint64()
	}
	if salt, ok := fields["salt"].(*big.Int); ok {
		event.Salt = salt
	}
	if event.Amount == nil || event.Fee == nil {
		return nil, fmt.Errorf("OrderLocked event is missing the locked amount")
	}
	return event, nil
}

// ParseClaimFinalized parses a ClaimFinalized event log.
func ParseClaimFinalized(contractABI abi.ABI, log types.Log) (*ClaimFinalizedEvent, error) {
	eventSig := contractABI.Events["ClaimFinalized"].ID
	if log.Topics[0] != eventSig {
		return nil, fmt.Errorf("not ClaimFinalized event")
	}
	if len(log.Topics) < 3 {
		return nil, fmt.Errorf("insufficient topics")
	}
	return &ClaimFinalizedEvent{
		OrderID: log.Topics[1].Hex(),
		Winner:  common.BytesToAddress(log.Topics[2].Bytes()).Hex(),
	}, nil
}

// WaitForReceipt polls until a transaction receipt is available.
func (c *OrderBookContract) WaitForReceipt(ctx context.Context, txHash common.Hash) (*types.Receipt, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		receipt, err := c.client.TransactionReceipt(ctx, txHash)
		if err == nil {
			return receipt, nil
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *OrderBookContract) sendTx(opts *bind.TransactOpts, data []byte) (*types.Transaction, error) {
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	nonce, err := c.client.PendingNonceAt(ctx, opts.From)
	if err != nil {
		return nil, fmt.Errorf("get nonce: %w", err)
	}
	gasPrice, err := c.client.SuggestGasPrice(ctx)
	if err != nil {
		gasPrice = big.NewInt(50_000_000_000)
	}

	msg := ethereum.CallMsg{
		From:     opts.From,
		To:       &c.address,
		GasPrice: gasPrice,
		Value:    opts.Value,
		Data:     data,
	}
	gasLimit, err := c.client.EstimateGas(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("estimate OrderBook transaction: %w", err)
	}

	tx := types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		GasPrice: gasPrice,
		Gas:      gasLimit,
		To:       &c.address,
		Value:    opts.Value,
		Data:     data,
	})

	signed, err := opts.Signer(opts.From, tx)
	if err != nil {
		return nil, fmt.Errorf("sign tx: %w", err)
	}

	err = c.client.SendTransaction(ctx, signed)
	if err != nil {
		return nil, fmt.Errorf("send tx: %w", err)
	}

	return signed, nil
}

// =============================================================================
// FillVault Contract
// =============================================================================

type FillVaultContract struct {
	address common.Address
	abi     abi.ABI
	client  *ethclient.Client
	chainID *big.Int
}

func NewFillVault(addr string, client *ethclient.Client) (*FillVaultContract, error) {
	parsed, err := abi.JSON(strings.NewReader(string(fillVaultABIBytes)))
	if err != nil {
		return nil, fmt.Errorf("parse FillVault ABI: %w", err)
	}
	chainID, err := client.ChainID(context.Background())
	if err != nil {
		return nil, fmt.Errorf("get chain ID: %w", err)
	}
	return &FillVaultContract{address: common.HexToAddress(addr), abi: parsed, client: client, chainID: chainID}, nil
}

func (c *FillVaultContract) ABI() abi.ABI { return c.abi }

// FillOrderETH fills an order with native currency.
func (c *FillVaultContract) FillOrderETH(opts *bind.TransactOpts, orderID [32]byte, recipient common.Address, sourceChainID uint64, sourceTxHash [32]byte) (*types.Transaction, error) {
	data, err := c.abi.Pack("fillOrderETH", orderID, recipient, big.NewInt(int64(sourceChainID)), sourceTxHash)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// FillOrderERC20 fills an order with ERC20 tokens from pool balance.
func (c *FillVaultContract) FillOrderERC20(opts *bind.TransactOpts, orderID [32]byte, token common.Address, amount *big.Int, recipient common.Address, sourceChainID uint64, sourceTxHash [32]byte) (*types.Transaction, error) {
	data, err := c.abi.Pack("fillOrderERC20", orderID, token, amount, recipient, big.NewInt(int64(sourceChainID)), sourceTxHash)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// GetBalance returns the solver's balance in the FillVault for a given token.
func (c *FillVaultContract) GetBalance(solver, token common.Address) (*big.Int, error) {
	data, err := c.abi.Pack("getBalance", solver, token)
	if err != nil {
		return nil, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return nil, err
	}
	var balance *big.Int
	err = c.abi.UnpackIntoInterface(&balance, "getBalance", result)
	return balance, err
}

// FilledOrders checks if an orderId has already been filled (dedup).
func (c *FillVaultContract) FilledOrders(orderID [32]byte) (bool, error) {
	data, err := c.abi.Pack("filledOrders", orderID)
	if err != nil {
		return false, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return false, err
	}
	var filled bool
	err = c.abi.UnpackIntoInterface(&filled, "filledOrders", result)
	return filled, err
}

// ParseOrderFilled parses an OrderFilled event log from FillVault.
func ParseOrderFilled(contractABI abi.ABI, log types.Log) (*OrderFilledEvent, error) {
	eventSig := contractABI.Events["OrderFilled"].ID
	if log.Topics[0] != eventSig {
		return nil, fmt.Errorf("not OrderFilled event")
	}
	if len(log.Topics) < 3 {
		return nil, fmt.Errorf("insufficient topics")
	}

	var ev OrderFilledEvent
	ev.OrderID = log.Topics[1].Hex()
	ev.Solver = common.BytesToAddress(log.Topics[2].Bytes()).Hex()
	ev.BlockNum = log.BlockNumber
	ev.TxHash = log.TxHash.Hex()

	unpacked, err := contractABI.Unpack("OrderFilled", log.Data)
	if err != nil {
		return nil, fmt.Errorf("unpack OrderFilled: %w", err)
	}
	if len(unpacked) >= 5 {
		ev.Token = unpacked[0].(common.Address).Hex()
		ev.Amount = unpacked[1].(*big.Int)
		ev.Recipient = unpacked[2].(common.Address).Hex()
		ev.SourceChainID = unpacked[3].(*big.Int).Uint64()
		b := unpacked[4].([32]byte)
		ev.FillTxHash = common.Hash(b).Hex()
	}
	return &ev, nil
}

// ParseFillTxHash extracts fillTxHash from a fill transaction receipt.
func ParseFillTxHash(contractABI abi.ABI, contractAddr common.Address, receipt *types.Receipt, orderID [32]byte) ([32]byte, error) {
	eventSig := contractABI.Events["OrderFilled"].ID
	for _, log := range receipt.Logs {
		if log.Address != contractAddr || len(log.Topics) == 0 || log.Topics[0] != eventSig {
			continue
		}
		if len(log.Topics) < 3 || log.Topics[1] != orderID {
			continue
		}
		ev, err := ParseOrderFilled(contractABI, *log)
		if err != nil {
			continue
		}
		return common.HexToHash(ev.FillTxHash), nil
	}
	return [32]byte{}, fmt.Errorf("OrderFilled event not found in receipt")
}

// WaitForReceipt polls until a transaction receipt is available.
func (c *FillVaultContract) WaitForReceipt(ctx context.Context, txHash common.Hash) (*types.Receipt, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		receipt, err := c.client.TransactionReceipt(context.Background(), txHash)
		if err == nil {
			return receipt, nil
		}
		time.Sleep(2 * time.Second)
	}
}

func (c *FillVaultContract) sendTx(opts *bind.TransactOpts, data []byte) (*types.Transaction, error) {
	nonce, err := c.client.PendingNonceAt(context.Background(), opts.From)
	if err != nil {
		return nil, fmt.Errorf("get nonce: %w", err)
	}
	gasPrice, err := c.client.SuggestGasPrice(context.Background())
	if err != nil {
		gasPrice = big.NewInt(50_000_000_000)
	}

	msg := ethereum.CallMsg{
		From:     opts.From,
		To:       &c.address,
		GasPrice: gasPrice,
		Value:    opts.Value,
		Data:     data,
	}
	gasLimit, err := c.client.EstimateGas(context.Background(), msg)
	if err != nil {
		gasLimit = 300_000
	}

	tx := types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		GasPrice: gasPrice,
		Gas:      gasLimit,
		To:       &c.address,
		Value:    opts.Value,
		Data:     data,
	})

	signed, err := opts.Signer(opts.From, tx)
	if err != nil {
		return nil, fmt.Errorf("sign tx: %w", err)
	}

	err = c.client.SendTransaction(context.Background(), signed)
	if err != nil {
		return nil, fmt.Errorf("send tx: %w", err)
	}

	return signed, nil
}

// =============================================================================
// SolverRegistry Contract
// =============================================================================

type SolverRegistryContract struct {
	address common.Address
	abi     abi.ABI
	client  *ethclient.Client
}

func NewSolverRegistry(addr string, client *ethclient.Client) (*SolverRegistryContract, error) {
	parsed, err := abi.JSON(strings.NewReader(string(solverRegistryABIBytes)))
	if err != nil {
		return nil, fmt.Errorf("parse SolverRegistry ABI: %w", err)
	}
	return &SolverRegistryContract{address: common.HexToAddress(addr), abi: parsed, client: client}, nil
}

func (c *SolverRegistryContract) Address() common.Address { return c.address }
func (c *SolverRegistryContract) ABI() abi.ABI            { return c.abi }

func (c *SolverRegistryContract) IsActiveSolver(solver common.Address) (bool, error) {
	data, err := c.abi.Pack("isActiveSolver", solver)
	if err != nil {
		return false, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return false, err
	}
	var active bool
	err = c.abi.UnpackIntoInterface(&active, "isActiveSolver", result)
	return active, err
}

// IsValidator reports whether the address holds a governance-approved validator
// seat (SolverRegistry.isValidator = approvedValidator AND active).
//
// This is the on-chain identity used to verify settlement certificates. It is NOT
// the same predicate as IsActiveSolver: solver registration is permissionless, so
// IsActiveSolver alone lets anyone mint M signing identities and forge a
// settlement certificate.
func (c *SolverRegistryContract) IsValidator(account common.Address) (bool, error) {
	data, err := c.abi.Pack("isValidator", account)
	if err != nil {
		return false, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return false, err
	}
	var ok bool
	err = c.abi.UnpackIntoInterface(&ok, "isValidator", result)
	return ok, err
}

// GetValidators returns the current governance-approved validator set.
// Used to filter gossiped signatures before assembling a proof: a non-validator
// signature does not count toward the on-chain threshold, so including it only
// makes the proof look larger than it actually is.
func (c *SolverRegistryContract) GetValidators() ([]common.Address, error) {
	data, err := c.abi.Pack("getValidators")
	if err != nil {
		return nil, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return nil, err
	}
	var addrs []common.Address
	err = c.abi.UnpackIntoInterface(&addrs, "getValidators", result)
	return addrs, err
}

func (c *SolverRegistryContract) IsChainSupported(solver common.Address, chainID uint64) (bool, error) {
	data, err := c.abi.Pack("isChainSupported", solver, big.NewInt(int64(chainID)))
	if err != nil {
		return false, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return false, err
	}
	var supported bool
	err = c.abi.UnpackIntoInterface(&supported, "isChainSupported", result)
	return supported, err
}

// SetCapacity updates the solver's serviceable amount for a chain.
// Callable by the solver itself (msg.sender auth in contract).
func (c *SolverRegistryContract) SetCapacity(opts *bind.TransactOpts, chainID uint64, newCapacity *big.Int) (*types.Transaction, error) {
	data, err := c.abi.Pack("setCapacity", big.NewInt(int64(chainID)), newCapacity)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// GetSolverCapacity reads a solver's remaining capacity for a chain.
func (c *SolverRegistryContract) GetSolverCapacity(solver common.Address, chainID uint64) (*big.Int, error) {
	data, err := c.abi.Pack("getSolverCapacity", solver, big.NewInt(int64(chainID)))
	if err != nil {
		return nil, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return nil, err
	}
	var capacity *big.Int
	err = c.abi.UnpackIntoInterface(&capacity, "getSolverCapacity", result)
	return capacity, err
}

func (c *SolverRegistryContract) sendTx(opts *bind.TransactOpts, data []byte) (*types.Transaction, error) {
	nonce, err := c.client.PendingNonceAt(context.Background(), opts.From)
	if err != nil {
		return nil, fmt.Errorf("get nonce: %w", err)
	}
	gasPrice, err := c.client.SuggestGasPrice(context.Background())
	if err != nil {
		gasPrice = big.NewInt(50_000_000_000)
	}

	msg := ethereum.CallMsg{
		From:     opts.From,
		To:       &c.address,
		GasPrice: gasPrice,
		Value:    opts.Value,
		Data:     data,
	}
	gasLimit, err := c.client.EstimateGas(context.Background(), msg)
	if err != nil {
		gasLimit = 300_000
	}

	tx := types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		GasPrice: gasPrice,
		Gas:      gasLimit,
		To:       &c.address,
		Value:    opts.Value,
		Data:     data,
	})

	signed, err := opts.Signer(opts.From, tx)
	if err != nil {
		return nil, fmt.Errorf("sign tx: %w", err)
	}

	err = c.client.SendTransaction(context.Background(), signed)
	if err != nil {
		return nil, fmt.Errorf("send tx: %w", err)
	}

	return signed, nil
}

// ========== SolverRegistry: Reputation ==========

// GetReputation reads a solver's reputation score.
func (c *SolverRegistryContract) GetReputation(solver common.Address) (uint64, error) {
	data, err := c.abi.Pack("getReputation", solver)
	if err != nil {
		return 0, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return 0, err
	}
	var score *big.Int
	err = c.abi.UnpackIntoInterface(&score, "getReputation", result)
	if err != nil {
		return 0, err
	}
	return score.Uint64(), nil
}

// SetEndpoint registers the solver endpoint on-chain.
func (c *SolverRegistryContract) SetEndpoint(opts *bind.TransactOpts, endpoint string) (*types.Transaction, error) {
	data, err := c.abi.Pack("setEndpoint", endpoint)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// GetAllActiveSolvers returns all active solvers with their stakes and reputations.
// SetDiscount registers the solver's fee discount on-chain (bps). 2026-10-24.
func (c *SolverRegistryContract) SetDiscount(opts *bind.TransactOpts, bps *big.Int) (*types.Transaction, error) {
	data, err := c.abi.Pack("setDiscount", bps)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// GetAllActiveSolversForChain returns every active solver plus stakes, reputations,
// on-chain discounts, per-chain capacities and per-chain support flags in ONE call.
// 2026-10-24 (M1): selection needs all six to filter by trading domain + capacity and to
// rank by on-chain discount with a per-order hash tie-break.

// rpcTimeout bounds selection-path view calls. 2026-10-24 fix: these used
// context.Background(), so a hung RPC blocked the whole 100 ms claim-processing ticker and
// stalled every pending order. 3 s is far above local RPC latency yet small enough that a
// dead endpoint degrades a single selection instead of the loop.
const rpcTimeout = 3 * time.Second

func (c *SolverRegistryContract) GetAllActiveSolversForChain(chainID *big.Int) (
	[]common.Address, []*big.Int, []*big.Int, []*big.Int, []*big.Int, []bool, error,
) {
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()

	data, err := c.abi.Pack("getAllActiveSolversForChain", chainID)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	res, err := c.client.CallContract(ctx, ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	out, err := c.abi.Unpack("getAllActiveSolversForChain", res)
	if err != nil || len(out) < 6 {
		return nil, nil, nil, nil, nil, nil, err
	}
	addrs, _ := out[0].([]common.Address)
	stakes, _ := out[1].([]*big.Int)
	reps, _ := out[2].([]*big.Int)
	discs, _ := out[3].([]*big.Int)
	caps, _ := out[4].([]*big.Int)
	supp, _ := out[5].([]bool)
	return addrs, stakes, reps, discs, caps, supp, nil
}

// GetAllDiscounts returns (addresses, discountsBps) for all active solvers in ONE call.
// 2026-10-24: batching avoids 5 sequential view calls inside the selection path (~1 s).
func (c *SolverRegistryContract) GetAllDiscounts() ([]common.Address, []*big.Int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()

	data, err := c.abi.Pack("getAllDiscounts")
	if err != nil {
		return nil, nil, err
	}
	res, err := c.client.CallContract(ctx, ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return nil, nil, err
	}
	out, err := c.abi.Unpack("getAllDiscounts", res)
	if err != nil || len(out) < 2 {
		return nil, nil, err
	}
	addrs, _ := out[0].([]common.Address)
	bps, _ := out[1].([]*big.Int)
	return addrs, bps, nil
}

// GetDiscount reads a solver's on-chain registered discount (bps). 2026-10-24.
func (c *SolverRegistryContract) GetDiscount(solver common.Address) (*big.Int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()

	data, err := c.abi.Pack("getDiscount", solver)
	if err != nil {
		return nil, err
	}
	res, err := c.client.CallContract(ctx, ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return nil, err
	}
	out, err := c.abi.Unpack("getDiscount", res)
	if err != nil || len(out) == 0 {
		return nil, err
	}
	if v, ok := out[0].(*big.Int); ok {
		return v, nil
	}
	return nil, fmt.Errorf("getDiscount: unexpected type %T", out[0])
}

func (c *SolverRegistryContract) GetAllActiveSolvers() ([]common.Address, []*big.Int, []*big.Int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()

	data, err := c.abi.Pack("getAllActiveSolvers")
	if err != nil {
		return nil, nil, nil, err
	}
	result, err := c.client.CallContract(ctx, ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	type ret struct {
		Solvers     []common.Address
		Stakes      []*big.Int
		Reputations []*big.Int
	}
	var r ret
	err = c.abi.UnpackIntoInterface(&r, "getAllActiveSolvers", result)
	return r.Solvers, r.Stakes, r.Reputations, err
}

// GetSolverEndpoint returns a solver's HTTP endpoint from the registry.
func (c *SolverRegistryContract) GetSolverEndpoint(solver common.Address) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()

	data, err := c.abi.Pack("getSolverEndpoint", solver)
	if err != nil {
		return "", err
	}
	result, err := c.client.CallContract(ctx, ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return "", err
	}
	var endpoint string
	err = c.abi.UnpackIntoInterface(&endpoint, "getSolverEndpoint", result)
	return endpoint, err
}
