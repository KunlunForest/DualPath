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

//go:embed abi/ThresholdSigVerifier.abi
var thresholdSigVerifierABIBytes []byte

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

// claimOrder bids for the right to fill an order.
func (c *OrderBookContract) ClaimOrder(opts *bind.TransactOpts, orderID [32]byte, discountBps *big.Int, endpoint string) (*types.Transaction, error) {
	data, err := c.abi.Pack("claimOrder", orderID, discountBps, endpoint)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// verifyOrder submits ECDSA settlement proof, transitioning order from Filled → Verified.
func (c *OrderBookContract) VerifyOrder(opts *bind.TransactOpts, orderID [32]byte, solverAddr common.Address, fillTxHash [32]byte, signature []byte) (*types.Transaction, error) {
	data, err := c.abi.Pack("verifyOrder", orderID, solverAddr, fillTxHash, signature)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// settleAndWithdraw withdraws funds for a Verified order.
func (c *OrderBookContract) SettleAndWithdraw(opts *bind.TransactOpts, orderID [32]byte) (*types.Transaction, error) {
	data, err := c.abi.Pack("settleAndWithdraw", orderID)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// AssignSolver submits a threshold-signed solver assignment (fast path).
func (c *OrderBookContract) AssignSolver(opts *bind.TransactOpts, orderID [32]byte, solver common.Address, endpoint string, signature []byte) (*types.Transaction, error) {
	data, err := c.abi.Pack("assignSolver", orderID, solver, endpoint, signature)
	if err != nil {
		return nil, err
	}
	return c.sendTx(opts, data)
}

// GetOrder reads the full order struct from the contract.
type OrderInfo struct {
	User        common.Address
	Token       common.Address
	Amount      *big.Int
	Fee         *big.Int
	TargetChain *big.Int
	Recipient   [32]byte
	Solver      common.Address
	Status      uint8
	Timeout     *big.Int
	LockedAt    *big.Int
	SettledFee  *big.Int
	ReportBond  *big.Int
	Endpoint    string
}

func (c *OrderBookContract) GetOrder(orderID [32]byte) (OrderInfo, error) {
	data, err := c.abi.Pack("getOrder", orderID)
	if err != nil {
		return OrderInfo{}, err
	}

	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return OrderInfo{}, err
	}

	// Manually unpack the Order tuple to avoid go-ethereum ABI struct-unpack bug.
	// getOrder returns a single tuple (Order struct) with 13 fields.
	method, ok := c.abi.Methods["getOrder"]
	if !ok {
		return OrderInfo{}, fmt.Errorf("getOrder method not found in ABI")
	}
	unpacked, err := method.Outputs.Unpack(result)
	if err != nil {
		return OrderInfo{}, err
	}
	if len(unpacked) != 1 {
		return OrderInfo{}, fmt.Errorf("expected 1 output, got %d", len(unpacked))
	}
	// The return is a struct{} whose field names must exactly match the ABI JSON names.
	tuple := unpacked[0].(struct {
		User          common.Address `json:"user"`
		Token         common.Address `json:"token"`
		Amount        *big.Int       `json:"amount"`
		Fee           *big.Int       `json:"fee"`
		TargetChainId *big.Int       `json:"targetChainId"`
		Recipient     [32]byte       `json:"recipient"`
		Solver        common.Address `json:"solver"`
		Status        uint8          `json:"status"`
		Timeout       *big.Int       `json:"timeout"`
		LockedAt      *big.Int       `json:"lockedAt"`
		SettledFee    *big.Int       `json:"settledFee"`
		ReportBond    *big.Int       `json:"reportBond"`
		Endpoint      string         `json:"endpoint"`
	})
	return OrderInfo{
		User:        tuple.User,
		Token:       tuple.Token,
		Amount:      tuple.Amount,
		Fee:         tuple.Fee,
		TargetChain: tuple.TargetChainId,
		Recipient:   tuple.Recipient,
		Solver:      tuple.Solver,
		Status:      tuple.Status,
		Timeout:     tuple.Timeout,
		LockedAt:    tuple.LockedAt,
		SettledFee:  tuple.SettledFee,
		ReportBond:  tuple.ReportBond,
		Endpoint:    tuple.Endpoint,
	}, nil
}

// GetChainRiskParams queries on-chain risk level and average settlement time for a target chain.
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
func (c *OrderBookContract) CalculateFee(amount *big.Int, targetChainID uint64) (*big.Int, error) {
	data, err := c.abi.Pack("calculateFee", amount, big.NewInt(int64(targetChainID)))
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
func ParseOrderLocked(contractABI abi.ABI, log types.Log) (*OrderLockedEvent, error) {
	eventSig := contractABI.Events["OrderLocked"].ID
	if log.Topics[0] != eventSig {
		return nil, fmt.Errorf("not OrderLocked event")
	}
	if len(log.Topics) < 3 {
		return nil, fmt.Errorf("insufficient topics")
	}
	orderID := log.Topics[1].Hex()
	user := common.BytesToAddress(log.Topics[2].Bytes()).Hex()

	var amount *big.Int
	if len(log.Data) >= 32 {
		amount = new(big.Int).SetBytes(log.Data[:32])
	} else {
		amount = big.NewInt(0)
	}

	return &OrderLockedEvent{
		OrderID:  orderID,
		User:     user,
		Amount:   amount,
		BlockNum: log.BlockNumber,
		TxHash:   log.TxHash.Hex(),
		LogIndex: uint(log.Index),
	}, nil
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
		receipt, err := c.client.TransactionReceipt(context.Background(), txHash)
		if err == nil {
			return receipt, nil
		}
		time.Sleep(2 * time.Second)
	}
}

func (c *OrderBookContract) sendTx(opts *bind.TransactOpts, data []byte) (*types.Transaction, error) {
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
func (c *SolverRegistryContract) GetAllActiveSolvers() ([]common.Address, []*big.Int, []*big.Int, error) {
	data, err := c.abi.Pack("getAllActiveSolvers")
	if err != nil {
		return nil, nil, nil, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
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
	data, err := c.abi.Pack("getSolverEndpoint", solver)
	if err != nil {
		return "", err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return "", err
	}
	var endpoint string
	err = c.abi.UnpackIntoInterface(&endpoint, "getSolverEndpoint", result)
	return endpoint, err
}

// =============================================================================
// ThresholdSigVerifier Contract
// =============================================================================

type VerifierContract struct {
	address common.Address
	abi     abi.ABI
	client  *ethclient.Client
}

func NewVerifier(addr string, client *ethclient.Client) (*VerifierContract, error) {
	parsed, err := abi.JSON(strings.NewReader(string(thresholdSigVerifierABIBytes)))
	if err != nil {
		return nil, fmt.Errorf("parse ThresholdSigVerifier ABI: %w", err)
	}
	return &VerifierContract{address: common.HexToAddress(addr), abi: parsed, client: client}, nil
}

// Verify performs a local eth_call to check an ECDSA multi-signature proof.
func (c *VerifierContract) Verify(orderID [32]byte, solver common.Address, fillTx [32]byte, signature []byte) (bool, error) {
	data, err := c.abi.Pack("verify", orderID, solver, fillTx, signature)
	if err != nil {
		return false, err
	}
	result, err := c.client.CallContract(context.Background(), ethereum.CallMsg{To: &c.address, Data: data}, nil)
	if err != nil {
		return false, err
	}
	var valid bool
	err = c.abi.UnpackIntoInterface(&valid, "verify", result)
	return valid, err
}
