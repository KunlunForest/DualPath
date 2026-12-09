package main

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
)

func TestDefenseGasReservationBoundsSignedEnvelope(t *testing.T) {
	opts := &bind.TransactOpts{GasLimit: 999999, GasPrice: big.NewInt(999)}
	cap, tip := big.NewInt(1_000_000_000), big.NewInt(100_000_000)
	reserve := big.NewInt(80_000_000_000_000)
	if err := applyDefenseGasBudget(opts, 80000, cap, tip, new(big.Int).Sub(reserve, big.NewInt(1))); err == nil {
		t.Fatal("under-reserved envelope was authorized")
	}
	if opts.GasLimit != 999999 || opts.GasPrice.Int64() != 999 {
		t.Fatal("rejection modified signing options")
	}
	if err := applyDefenseGasBudget(opts, 80000, cap, tip, reserve); err != nil {
		t.Fatal(err)
	}
	cap.SetInt64(2)
	tip.SetInt64(1)
	if opts.GasPrice != nil || opts.GasLimit != 80000 || opts.GasFeeCap.Int64() != 1_000_000_000 || opts.GasTipCap.Int64() != 100_000_000 {
		t.Fatal("signed fee cap was not independent of mutable inputs")
	}
}
