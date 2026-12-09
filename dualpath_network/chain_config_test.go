//go:build integration

package main

import (
	"math/big"
	"testing"
)

// Checks field isolation, default behavior, governance, batch atomicity and
// uint64 boundaries. It does not duplicate the fee formula.
func TestPackedChainRiskConfiguration(t *testing.T) {
	f := newCommitteeEVM(t)
	f.setup()
	a, b := big.NewInt(31338), big.NewInt(31339)
	check := func(chain *big.Int, level uint8, seconds, confirmations *big.Int) {
		t.Helper()
		if got := f.call(f.book, "chainRiskLevel", chain)[0].(uint8); got != level {
			t.Fatalf("risk %d != %d", got, level)
		}
		if got := f.call(f.book, "chainAvgSettlementTime", chain)[0].(*big.Int); got.Cmp(seconds) != 0 {
			t.Fatalf("time %s != %s", got, seconds)
		}
		if got := f.call(f.book, "chainConfirmations", chain)[0].(*big.Int); got.Cmp(confirmations) != 0 {
			t.Fatalf("depth %s != %s", got, confirmations)
		}
	}
	check(b, 0, big.NewInt(0), big.NewInt(0))
	defaults := f.call(f.book, "getChainRiskParams", b)
	if defaults[0].(uint8) != 2 || defaults[1].(*big.Int).Uint64() != 300 {
		t.Fatal("defaults changed")
	}
	f.tx(f.book, 0, nil, "setChainConfirmations", a, big.NewInt(64))
	f.tx(f.book, 0, nil, "setChainRiskParams", a, uint8(3), big.NewInt(180))
	check(a, 3, big.NewInt(180), big.NewInt(64))
	feeBefore := f.call(f.book, "calculateFeeWithGasPrice", eth, a, big.NewInt(1))[0].(*big.Int)
	f.tx(f.book, 0, nil, "setChainConfirmations", a, big.NewInt(32))
	check(a, 3, big.NewInt(180), big.NewInt(32))
	f.tx(f.book, 0, nil, "setChainConfirmations", a, big.NewInt(64))
	feeAfter := f.call(f.book, "calculateFeeWithGasPrice", eth, a, big.NewInt(1))[0].(*big.Int)
	if feeBefore.Cmp(feeAfter) != 0 {
		t.Fatal("updating depth damaged fee configuration")
	}
	f.reject(f.book, 1, nil, "setChainConfirmations", a, big.NewInt(1))
	f.reject(f.book, 1, nil, "setChainRiskParams", a, uint8(1), big.NewInt(1))
	f.tx(f.book, 0, nil, "setChainRiskParamsBatch", []*big.Int{a, b}, []uint8{4, 1}, []*big.Int{big.NewInt(240), big.NewInt(30)})
	check(a, 4, big.NewInt(240), big.NewInt(64))
	check(b, 1, big.NewInt(30), big.NewInt(0))
	max := new(big.Int).SetUint64(^uint64(0))
	overflow := new(big.Int).Lsh(big.NewInt(1), 64)
	f.tx(f.book, 0, nil, "setChainConfirmations", b, max)
	f.tx(f.book, 0, nil, "setChainRiskParams", b, uint8(2), max)
	check(b, 2, max, max)
	f.reject(f.book, 0, nil, "setChainConfirmations", b, overflow)
	f.reject(f.book, 0, nil, "setChainRiskParams", b, uint8(2), overflow)
	f.reject(f.book, 0, nil, "setChainRiskParamsBatch", []*big.Int{a, b}, []uint8{1, 1}, []*big.Int{big.NewInt(1), overflow})
	check(a, 4, big.NewInt(240), big.NewInt(64))
	check(b, 2, max, max)
	f.tx(f.book, 0, nil, "setChainConfirmations", b, big.NewInt(0))
	check(b, 2, max, big.NewInt(0))
}

// Exhaust the uint8 getter domain: the old mapping was constructor-only.
// Chain-specific confirmation overrides remain mutable and are tested above.
func TestRiskConfirmationConstantsPreserveAllLevels(t *testing.T) {
	f := accountableFixture(t, 4, 3)
	expected := map[uint8]int64{1: 64, 2: 32, 3: 5, 4: 1}
	for i := 0; i < 256; i++ {
		got := f.call(f.book, "riskConfirmations", uint8(i))[0].(*big.Int)
		if got.Cmp(big.NewInt(expected[uint8(i)])) != 0 {
			t.Fatalf("level %d changed", i)
		}
	}
}
