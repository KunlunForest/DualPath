package main

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
)

// Confirmation depth is an explicit risk policy, never a synonym for finality.
// An omitted policy means finalized. Unsupported tags fail closed.
type FinalityPolicy struct {
	Mode          string `json:"mode"`
	Confirmations uint64 `json:"confirmations,omitempty"`
}

func (p FinalityPolicy) normalized() (FinalityPolicy, error) {
	if p.Mode == "" {
		p.Mode = "finalized"
	}
	switch p.Mode {
	case "finalized":
		if p.Confirmations != 0 {
			return p, errors.New("finalized policy must not specify confirmations")
		}
	case "confirmations":
		if p.Confirmations == 0 {
			return p, errors.New("confirmation policy requires a positive depth")
		}
	default:
		return p, fmt.Errorf("unsupported finality mode %q", p.Mode)
	}
	return p, nil
}

type headerReader interface {
	HeaderByNumber(context.Context, *big.Int) (*types.Header, error)
}

var ErrNotFinal = errors.New("event has not reached the configured finality policy")
var ErrOrphan = errors.New("event block is no longer canonical")

// EventRef identifies the actual receipt/log, not FillVault's synthetic record hash.
type EventRef struct {
	ChainID     uint64 `json:"chainId"`
	Contract    string `json:"contract"`
	BlockNumber uint64 `json:"blockNumber"`
	BlockHash   string `json:"blockHash"`
	TxHash      string `json:"txHash"`
	LogIndex    uint   `json:"logIndex"`
}

func finalityHead(ctx context.Context, client headerReader, policy FinalityPolicy) (*types.Header, error) {
	p, err := policy.normalized()
	if err != nil {
		return nil, err
	}
	tag := big.NewInt(int64(rpc.FinalizedBlockNumber))
	if p.Mode == "confirmations" {
		tag = nil
	}
	h, err := client.HeaderByNumber(ctx, tag)
	if err != nil {
		return nil, fmt.Errorf("%s head: %w", p.Mode, err)
	}
	if h == nil || h.Number == nil {
		return nil, errors.New("missing finality header")
	}
	if p.Mode == "confirmations" {
		// Depth includes the event's own block: one confirmation means inclusion.
		if h.Number.Uint64()+1 < p.Confirmations {
			return nil, ErrNotFinal
		}
		return client.HeaderByNumber(ctx, new(big.Int).SetUint64(h.Number.Uint64()+1-p.Confirmations))
	}
	return h, nil
}

func checkEventFinality(ctx context.Context, client headerReader, policy FinalityPolicy, ref EventRef) (*types.Header, error) {
	if common.HexToHash(ref.BlockHash) == (common.Hash{}) || common.HexToHash(ref.TxHash) == (common.Hash{}) {
		return nil, errors.New("event lacks a block/transaction hash; reindex required")
	}
	anchor, err := finalityHead(ctx, client, policy)
	if err != nil {
		return nil, err
	}
	if anchor.Number.Uint64() < ref.BlockNumber {
		return nil, ErrNotFinal
	}
	h, err := client.HeaderByNumber(ctx, new(big.Int).SetUint64(ref.BlockNumber))
	if err != nil {
		return nil, err
	}
	if h == nil || !strings.EqualFold(h.Hash().Hex(), ref.BlockHash) {
		return nil, ErrOrphan
	}
	// Re-read the anchor to reject an RPC view that changed during the check.
	again, err := client.HeaderByNumber(ctx, anchor.Number)
	if err != nil {
		return nil, err
	}
	if again == nil || again.Hash() != anchor.Hash() {
		return nil, ErrOrphan
	}
	return anchor, nil
}

func (c DualPathNodeConfig) chainConfig(chainID uint64) (ChainConfig, bool) {
	if c.SourceChain.ChainID == chainID {
		return c.SourceChain, true
	}
	for _, chain := range c.DestinationChains {
		if chain.ChainID == chainID {
			return chain, true
		}
	}
	return ChainConfig{}, false
}
