package main

import (
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
)

// applyDefenseGasBudget binds an executor's transaction envelope to an already
// reserved budget. Values come from trusted operator configuration/reservations,
// never from the learned planner. A higher base fee causes non-inclusion rather
// than an automatic increase in the authorized spend. The caller still owns
// nonce serialization, reservation accounting, canonicality and term checks.
// This adapter is opt-in; it does not silently modify the existing solver loop.
func applyDefenseGasBudget(opts *bind.TransactOpts, limit uint64, maxFee, tip, reserved *big.Int) error {
	if opts == nil || limit < 21000 || maxFee == nil || tip == nil || reserved == nil || maxFee.Sign() <= 0 || tip.Sign() < 0 || tip.Cmp(maxFee) > 0 || reserved.Sign() < 0 {
		return fmt.Errorf("invalid defense gas budget")
	}
	bound := new(big.Int).Mul(new(big.Int).SetUint64(limit), maxFee)
	if reserved.Cmp(bound) < 0 {
		return fmt.Errorf("gas envelope exceeds reserved execution budget")
	}
	opts.GasLimit = limit
	opts.GasPrice = nil
	opts.GasFeeCap = new(big.Int).Set(maxFee)
	opts.GasTipCap = new(big.Int).Set(tip)
	return nil
}
