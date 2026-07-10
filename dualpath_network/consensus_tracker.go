package main

import (
	"log/slog"
	"strings"
	"sync"
	"time"
)

// ConsensusTracker monitors validator participation in HotStuff consensus rounds.
// It records which validators signed each round's QC, enabling detection of
// long-term absence (长期缺席) for the governance reputation system.
type ConsensusTracker struct {
	store *Store

	// validatorSet: address (lowercase) → validator index
	validatorSet map[string]uint64

	mu sync.Mutex
}

func NewConsensusTracker(store *Store, validatorSet map[string]uint64) *ConsensusTracker {
	return &ConsensusTracker{
		store:        store,
		validatorSet: validatorSet,
	}
}

// TrackRound records which validators participated in a HotStuff round (signed the QC)
// and which were expected but absent.
//
// Called from onHotStuffDecided after a block is committed.
func (ct *ConsensusTracker) TrackRound(height uint64, signers map[string]string) {
	ct.mu.Lock()
	defer ct.mu.Unlock()

	now := time.Now().Unix()
	present := make(map[string]bool)

	for addr := range signers {
		addrLower := strings.ToLower(addr)
		present[addrLower] = true
		ct.store.UpsertConsensusRound(height, addrLower, true, now)
	}

	// Mark absent validators
	for addr := range ct.validatorSet {
		if !present[addr] {
			ct.store.UpsertConsensusRound(height, addr, false, now)
		}
	}

	slog.Debug("consensus: round tracked",
		"height", height,
		"present", len(present),
		"total", len(ct.validatorSet),
	)
}

// GetRecentStats returns participation statistics for a validator over the last N rounds.
// Returns: roundsPresent, roundsTotal, participationRate (0.0 - 1.0)
func (ct *ConsensusTracker) GetRecentStats(validatorAddr string, lastNRounds uint64) (present uint64, total uint64, rate float64) {
	addrLower := strings.ToLower(validatorAddr)
	rounds, err := ct.store.GetRecentConsensusRounds(addrLower, lastNRounds)
	if err != nil {
		return 0, 0, 0
	}

	total = uint64(len(rounds))
	for _, r := range rounds {
		if r.Signed {
			present++
		}
	}

	if total > 0 {
		rate = float64(present) / float64(total)
	}
	return
}

// GetLowParticipationValidators returns validators with participation below the
// threshold over the last N rounds. These should be reviewed by governance.
func (ct *ConsensusTracker) GetLowParticipationValidators(lastNRounds uint64, threshold float64) []string {
	var low []string

	for addr := range ct.validatorSet {
		present, total, rate := ct.GetRecentStats(addr, lastNRounds)
		if total > 0 && rate < threshold {
			slog.Warn("consensus: low participation detected",
				"validator", addr[:10]+"...",
				"present", present,
				"total", total,
				"rate", rate,
			)
			low = append(low, addr)
		}
	}

	return low
}
