package main

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
)

func validateDeploymentBlock(ctx context.Context, client *ethclient.Client, address common.Address, deployment uint64) error {
	if address == (common.Address{}) {
		return errors.New("zero contract address")
	}
	current, err := client.CodeAt(ctx, address, nil)
	if err != nil {
		return err
	}
	if len(current) == 0 {
		return errors.New("configured contract has no code")
	}
	if deployment == 0 {
		return nil
	} // Full genesis scan cannot omit earlier fills.
	before, err := client.CodeAt(ctx, address, new(big.Int).SetUint64(deployment-1))
	if err != nil {
		return fmt.Errorf("deployment-boundary lookup: %w", err)
	}
	at, err := client.CodeAt(ctx, address, new(big.Int).SetUint64(deployment))
	if err != nil {
		return err
	}
	if len(before) != 0 || len(at) == 0 {
		return errors.New("deploymentBlock must be the actual contract creation block or zero")
	}
	return nil
}

func (c DualPathNodeConfig) destinationToken(chain uint64, source string) (string, error) {
	if common.HexToAddress(source) == (common.Address{}) {
		return common.Address{}.Hex(), nil
	}
	config, ok := c.chainConfig(chain)
	if !ok {
		return "", errors.New("unknown destination chain")
	}
	for token, mapped := range config.TokenMappings {
		if strings.EqualFold(token, source) && common.IsHexAddress(mapped) && common.HexToAddress(mapped) != (common.Address{}) {
			return mapped, nil
		}
	}
	return "", errors.New("explicit ERC20 mapping required (equal base-unit amounts)")
}

// Verify each event is in the canonical successful receipt at its exact log
// position. Local cached JSON and synthetic fill hashes are not chain evidence.
func verifyReceipt(ctx context.Context, client *ethclient.Client, ref EventRef, orderID string) error {
	receipt, err := client.TransactionReceipt(ctx, common.HexToHash(ref.TxHash))
	if err != nil {
		return err
	}
	if receipt.Status != types.ReceiptStatusSuccessful || receipt.BlockHash != common.HexToHash(ref.BlockHash) || receipt.BlockNumber.Uint64() != ref.BlockNumber {
		return ErrOrphan
	}
	for _, l := range receipt.Logs {
		if l.Index == ref.LogIndex && l.Address == common.HexToAddress(ref.Contract) && len(l.Topics) > 1 && l.Topics[1] == common.HexToHash(orderID) && !l.Removed {
			return nil
		}
	}
	return errors.New("receipt does not contain the observed event")
}

func validateRecordedFinality(ctx context.Context, store *Store, client headerReader, chain uint64) error {
	if err := store.CheckChain(chain); err != nil {
		return err
	}
	rows, err := store.db.Query(`SELECT height,hash FROM finalized_anchors WHERE chain_id=? ORDER BY height DESC`, chain)
	if err != nil {
		return err
	}
	type checkpoint struct {
		height uint64
		hash   string
	}
	var anchors []checkpoint
	for rows.Next() {
		var a checkpoint
		if err := rows.Scan(&a.height, &a.hash); err != nil {
			rows.Close()
			return err
		}
		anchors = append(anchors, a)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	// Check every previously certified anchor: the provider must preserve the
	// entire finalized prefix, even if a later head happens to have advanced.
	for _, a := range anchors {
		h, err := client.HeaderByNumber(ctx, new(big.Int).SetUint64(a.height))
		if err != nil {
			return err
		}
		if h == nil || !strings.EqualFold(h.Hash().Hex(), a.hash) {
			if err := store.HaltChain(chain, "previously finalized block was replaced"); err != nil {
				return err
			}
			return store.CheckChain(chain)
		}
	}
	return nil
}

func (ve *ValidatorEngine) checkSettlementFinality(orderID string) error {
	lock, err := ve.store.GetLock(orderID)
	if err != nil {
		return err
	}
	fill, err := ve.store.GetFill(orderID)
	if err != nil {
		return err
	}
	if lock == nil || fill == nil || !ve.verifyMatch(lock, fill) {
		return errors.New("incomplete or mismatched lock/fill")
	}
	source, err := ve.store.eventRef(orderID, "lock")
	if err != nil {
		return err
	}
	destination, err := ve.store.eventRef(orderID, "fill")
	if err != nil {
		return err
	}
	if source.ChainID != ve.cfg.SourceChain.ChainID || !strings.EqualFold(source.Contract, ve.cfg.Contracts.OrderBook) {
		return errors.New("source event domain mismatch")
	}
	for _, ref := range []EventRef{source, destination} {
		client := ve.sourceClient
		if ref.ChainID != source.ChainID {
			client = ve.destinationClients[ref.ChainID]
		}
		if client == nil {
			return errors.New("unknown receipt chain")
		}
		chain, ok := ve.cfg.chainConfig(ref.ChainID)
		if !ok {
			return errors.New("missing chain policy")
		}
		if err := validateRecordedFinality(ve.ctx, ve.store, client, ref.ChainID); err != nil {
			return err
		}
		anchor, err := checkEventFinality(ve.ctx, client, chain.Finality, ref)
		if err != nil {
			return err
		}
		if err := verifyReceipt(ve.ctx, client, ref, orderID); err != nil {
			return err
		}
		policy, _ := chain.Finality.normalized()
		if policy.Mode == "finalized" {
			if err := ve.store.RecordFinality(ref.ChainID, anchor); err != nil {
				return err
			}
		}
	}
	header, err := ve.destinationClients[destination.ChainID].HeaderByNumber(ve.ctx, new(big.Int).SetUint64(destination.BlockNumber))
	if err != nil {
		return err
	}
	order, err := ve.store.GetOrder(orderID)
	if err != nil || order == nil {
		return fmt.Errorf("missing order: %v", err)
	}
	if header.Time > uint64(order.Timeout) {
		return errors.New("fill occurred after the authorized destination deadline")
	}
	return nil
}
