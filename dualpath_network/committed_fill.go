package main

import (
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"math/big"
)

type CommittedFillTerms struct {
	SourceChainId      *big.Int
	SourceOrderBook    common.Address
	User               common.Address
	Salt               *big.Int
	SourceToken        common.Address
	Amount             *big.Int
	Fee                *big.Int
	DestinationChainId *big.Int
	Recipient          [32]byte
	Deadline           *big.Int
}

func committedFillTerms(chain uint64, book common.Address, t OrderTerms) CommittedFillTerms {
	return CommittedFillTerms{new(big.Int).SetUint64(chain), book, t.User, t.Salt, t.Token, t.Amount, t.Fee, t.Chain, t.Recipient, t.Deadline}
}
func (c *FillVaultContract) FillCommittedETH(opts *bind.TransactOpts, id [32]byte, t CommittedFillTerms, source [32]byte) (*types.Transaction, error) {
	data, e := c.abi.Pack("fillCommittedETH", id, t, source)
	if e != nil {
		return nil, e
	}
	return c.sendTx(opts, data)
}
func (c *FillVaultContract) FillCommittedERC20(opts *bind.TransactOpts, id [32]byte, t CommittedFillTerms, token common.Address, source [32]byte) (*types.Transaction, error) {
	data, e := c.abi.Pack("fillCommittedERC20", id, t, token, source)
	if e != nil {
		return nil, e
	}
	return c.sendTx(opts, data)
}
