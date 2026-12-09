// Command testnetcheck reports whether the public-testnet latency run is funded.
//
// It reads the deployer key file, prints the address and balance on every configured
// RPC, and turns the measured base fee into a gas budget for the V2 deployment and a
// 20-order run. It sends no transactions.
package main

import (
	"context"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Gas budgets measured on the local V2 stack, plus headroom for faucet-sized runs.
type chainBudget struct {
	Name     string
	URL      string
	GasUnits uint64
	Role     string
}

func main() {
	keyPath := flag.String("key", "Experiment/latency_v2/sepolia-deployer.key", "deployer key file")
	flag.Parse()

	raw, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read key: %v\n", err)
		os.Exit(1)
	}
	key, err := crypto.HexToECDSA(strings.TrimPrefix(strings.TrimSpace(string(raw)), "0x"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse key: %v\n", err)
		os.Exit(1)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	fmt.Printf("deployer %s\n\n", addr.Hex())

	budgets := []chainBudget{
		{"sepolia", "https://ethereum-sepolia-rpc.publicnode.com", 24_000_000, "5 contract deploys, 6 committee registrations, epoch, 20 orders, 20 settlements"},
		{"base-sepolia", "https://base-sepolia-rpc.publicnode.com", 3_000_000, "FillVault deploy, route bind, 20 committed fills"},
		{"op-sepolia", "https://optimism-sepolia-rpc.publicnode.com", 3_000_000, "alternative L2"},
		{"arbitrum-sepolia", "https://arbitrum-sepolia-rpc.publicnode.com", 3_000_000, "alternative L2"},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	var needEthSep, needEthL2 *big.Float
	for _, b := range budgets {
		c, err := ethclient.Dial(b.URL)
		if err != nil {
			fmt.Printf("%-18s DIAL ERROR %v\n", b.Name, err)
			continue
		}
		bal, err := c.BalanceAt(ctx, addr, nil)
		if err != nil {
			fmt.Printf("%-18s BALANCE ERROR %v\n", b.Name, err)
			c.Close()
			continue
		}
		head, err := c.HeaderByNumber(ctx, nil)
		if err != nil {
			fmt.Printf("%-18s HEAD ERROR %v\n", b.Name, err)
			c.Close()
			continue
		}
		chainID, _ := c.ChainID(ctx)
		c.Close()

		baseFee := head.BaseFee
		if baseFee == nil {
			baseFee = big.NewInt(1_000_000_000)
		}
		// Worst case: 10x the current base fee, plus a 0.1 gwei tip (the harness uses a
		// deliberately small tip so a faucet-sized balance is enough).
		gasPrice := new(big.Int).Add(new(big.Int).Mul(baseFee, big.NewInt(10)), big.NewInt(100_000_000))
		cost := new(big.Int).Mul(new(big.Int).SetUint64(b.GasUnits), gasPrice)

		have := new(big.Float).Quo(new(big.Float).SetInt(bal), big.NewFloat(1e18))
		want := new(big.Float).Quo(new(big.Float).SetInt(cost), big.NewFloat(1e18))
		status := "OK"
		if bal.Cmp(cost) < 0 {
			status = "UNDERFUNDED"
		}
		fmt.Printf("%-18s chain=%d balance=%7.4f ETH  baseFee=%d wei  worst-case need=%7.4f ETH  %s\n    %s\n",
			b.Name, chainID.Uint64(), have, baseFee, want, status, b.Role)

		if b.Name == "sepolia" {
			needEthSep = want
		} else if b.Name == "base-sepolia" {
			needEthL2 = want
		}
	}
	fmt.Printf("\nfaucet target: %s\n", addr.Hex())
	fmt.Printf("send at least %.4f ETH on Sepolia", needEthSep)
	if needEthL2 != nil {
		fmt.Printf(" and %.4f ETH on Base Sepolia", needEthL2)
	}
	fmt.Println(" (faucets usually give 0.5-1 ETH, so one request per chain is enough)")
	_ = common.Address{}
}
