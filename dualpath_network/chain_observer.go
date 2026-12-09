package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

type observationClient interface {
	headerReader
	FilterLogs(context.Context, ethereum.FilterQuery) ([]types.Log, error)
}

// scanCanonical resumes at a hash-anchored cursor. It also runs at equal or lower
// head heights, so same-height replacement and head regression are detected.
func scanCanonical(ctx context.Context, store *Store, client observationClient, chain ChainConfig, contract common.Address, topic common.Hash, prepare func(types.Log) (observedEvent, error), applied func(observedEvent)) error {
	if err := store.CheckChain(chain.ChainID); err != nil {
		return err
	}
	head, err := client.HeaderByNumber(ctx, nil)
	if err != nil {
		return err
	}
	if head == nil || head.Number == nil {
		return errors.New("missing latest header")
	}
	last, hash, exists, err := store.latestObservedBlock(chain.ChainID)
	if err != nil {
		return err
	}
	if exists {
		canonical, readErr := client.HeaderByNumber(ctx, new(big.Int).SetUint64(last))
		if last > head.Number.Uint64() || readErr == nil && (canonical == nil || !strings.EqualFold(canonical.Hash().Hex(), hash)) {
			ancestor := int64(last)
			if last > head.Number.Uint64() {
				ancestor = int64(head.Number.Uint64())
			}
			for ; ancestor >= int64(chain.DeploymentBlock); ancestor-- {
				old, e := store.observedHash(chain.ChainID, uint64(ancestor))
				if e != nil && !errors.Is(e, sql.ErrNoRows) {
					return e
				}
				current, e := client.HeaderByNumber(ctx, big.NewInt(ancestor))
				if e != nil {
					return e
				}
				if current != nil && strings.EqualFold(current.Hash().Hex(), old) {
					break
				}
			}
			if err := store.rollbackObserved(chain.ChainID, ancestor); err != nil {
				return err
			}
			last, hash, exists, err = store.latestObservedBlock(chain.ChainID)
			if err != nil {
				return err
			}
		} else if readErr != nil {
			return readErr
		}
	}
	next := chain.DeploymentBlock
	if exists {
		next = last + 1
	}
	// Bound each pass, retaining all history rather than silently skipping to head-50.
	end := head.Number.Uint64()
	if end >= next && end-next > 255 {
		end = next + 255
	}
	for number := next; number <= end; number++ {
		h, err := client.HeaderByNumber(ctx, new(big.Int).SetUint64(number))
		if err != nil {
			return err
		}
		if h == nil {
			return errors.New("missing canonical block")
		}
		if exists && !strings.EqualFold(h.ParentHash.Hex(), hash) {
			return errors.New("chain changed during scan; retry")
		}
		blockHash := h.Hash()
		logs, err := client.FilterLogs(ctx, ethereum.FilterQuery{BlockHash: &blockHash, Addresses: []common.Address{contract}, Topics: [][]common.Hash{{topic}}})
		if err != nil {
			return err
		}
		events := make([]observedEvent, 0, len(logs))
		for _, l := range logs {
			if l.Removed || l.Address != contract || l.BlockHash != blockHash || l.BlockNumber != number || len(l.Topics) == 0 || l.Topics[0] != topic {
				return errors.New("RPC returned a log outside requested canonical block")
			}
			e, err := prepare(l)
			if err != nil {
				return fmt.Errorf("prepare event: %w", err)
			}
			e.Log = l
			events = append(events, e)
		}
		again, err := client.HeaderByNumber(ctx, h.Number)
		if err != nil {
			return err
		}
		if again == nil || again.Hash() != blockHash {
			return errors.New("block changed while indexing; retry")
		}
		if err := store.commitObservedBlock(chain.ChainID, h, events); err != nil {
			return err
		}
		for _, e := range events {
			if applied != nil {
				applied(e)
			}
		}
		exists = true
		hash = blockHash.Hex()
		if number == ^uint64(0) {
			break
		}
	}
	return nil
}
