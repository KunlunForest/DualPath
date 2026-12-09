//go:build integration

package main

import (
	"context"
	"encoding/json"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/node"
	"math/big"
	"os"
	"testing"
)

// Earlier gas-only fixtures used a single backend for both domains. The bound
// vault now enforces destination chain, so use a real second domain for fills.
func committedFixtureFill(f *committeeEVM, create *types.Receipt, key int, options ...func(*node.Config, *ethconfig.Config)) *types.Receipt {
	id, o := f.orderLocked(create)
	cid, e := f.backend.Client().ChainID(context.Background())
	if e != nil {
		f.t.Fatal(e)
	}
	opts := append([]func(*node.Config, *ethconfig.Config){func(_ *node.Config, c *ethconfig.Config) {
		cc := *c.Genesis.Config
		cc.ChainID = o.Terms.Chain
		c.Genesis.Config = &cc
	}}, options...)
	d := newGasEVM(f.t, key+2, opts...)
	v := d.deployDest("FillVault")
	d.tx(v, 0, nil, "bindRoute", cid, f.book.address, common.Address{}, common.Address{})
	return d.tx(v, key, o.Terms.Amount, "fillCommittedETH", id, committedFillTerms(cid.Uint64(), f.book.address, o.Terms), create.TxHash)
}

// Unlabelled pretraining corpus: actual local OrderLocked receipts. This is
// controlled local-chain data, NOT public Ethereum activity or attack labels.
func TestExportBehaviorReceiptCorpus(t *testing.T) {
	output := os.Getenv("DUALPATH_BEHAVIOR_CORPUS")
	if output == "" {
		t.Skip("set corpus output")
	}
	f := accountableFixture(t, 6, 4)
	var events []map[string]interface{}
	// Every episode uses new source-order ids; address identity is never a feature.
	for episode := 0; episode < 24; episode++ {
		for tick := 0; tick < 40; tick++ {
			for user := 0; user < 4; user++ {
				period := 3 + (episode+user)%7
				count := 0
				if (tick+user)%period == 0 {
					count = 1
				}
				if (episode+user)%3 == 0 && tick%17 < 3 {
					count = 2
				}
				for j := 0; j < count; j++ {
					value := big.NewInt(int64(20+(episode*31+tick*7+user*19+j*11)%160) * 1000000000000000)
					receipt := f.tx(f.book, user, value, "createOrderETH", big.NewInt(31338), common.BytesToHash(f.address(8).Bytes()), f.deadline(), big.NewInt(int64(1000000+episode*10000+tick*100+user*10+j)))
					id, o := f.orderLocked(receipt)
					events = append(events, map[string]interface{}{"episode": episode, "tick": tick, "actor": o.Terms.User.Hex(), "order_id": id.Hex(), "amount_wei": o.Terms.Amount.String(), "fee_wei": o.Terms.Fee.String(), "block_number": receipt.BlockNumber.Uint64(), "block_hash": receipt.BlockHash.Hex(), "tx_hash": receipt.TxHash.Hex(), "chain_id": 1337, "contract": f.book.address.Hex()})
				}
			}
		}
	}
	raw, e := json.MarshalIndent(map[string]interface{}{"scope": "controlled local Geth receipt corpus; scheduled tick is workload time, not block height", "episodes": 24, "horizon": 40, "events": events}, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(output, raw, 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("exported %d actual local source receipts", len(events))
}
