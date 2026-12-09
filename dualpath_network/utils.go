package main

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// InitLogger initializes the structured logger.
func InitLogger(level string) {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	h := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: l})
	slog.SetDefault(slog.New(h))
}

// WeiToBig converts a decimal string wei amount to *big.Int.
func WeiToBig(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return big.NewInt(0)
	}
	return v
}

// Retry executes fn with exponential backoff up to maxRetries attempts.
func Retry(maxRetries int, baseDelay time.Duration, fn func() error) error {
	var err error
	for i := 0; i <= maxRetries; i++ {
		err = fn()
		if err == nil {
			return nil
		}
		if i < maxRetries {
			delay := baseDelay * (1 << i)
			slog.Warn("retrying", "attempt", i+1, "delay", delay, "error", err)
			time.Sleep(delay)
		}
	}
	return fmt.Errorf("retry exhausted after %d attempts: %w", maxRetries+1, err)
}

// IsRetryable checks if an error is transient (RPC timeout, network, etc.).
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "timeout") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "EOF") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "429") ||
		strings.Contains(msg, "nonce too low") ||
		strings.Contains(msg, "replacement transaction underpriced")
}

// Bytes32ToAddress converts a bytes32 hex string to an Ethereum address (last 20 bytes).
func Bytes32ToAddress(b32 string) common.Address {
	b32 = strings.TrimPrefix(b32, "0x")
	b, _ := hex.DecodeString(b32)
	if len(b) == 32 {
		b = b[12:]
	}
	return common.BytesToAddress(b)
}

// AddressToBytes32 converts an Ethereum address to a bytes32 hex string (left-padded).
func AddressToBytes32(addr common.Address) string {
	b := addr.Bytes()
	padded := make([]byte, 32)
	copy(padded[12:], b)
	return "0x" + hex.EncodeToString(padded)
}

// calculateBond computes the bond required to claim an order.
// Mirrors OrderBook._calculateBond: max(amount * 500 / 10000, 0.01 ether)
func calculateBond(amountStr string) *big.Int {
	amount := WeiToBig(amountStr)
	bond := new(big.Int).Mul(amount, big.NewInt(500))
	bond = bond.Div(bond, big.NewInt(10000))                      // 5%
	minBond := new(big.Int).Mul(big.NewInt(10), big.NewInt(1e15)) // 0.01 ether
	if bond.Cmp(minBond) < 0 {
		return minBond
	}
	return bond
}

// shortID returns a shortened order ID for logging.
func shortID(id string) string {
	if len(id) > 20 {
		return id[:20] + "..."
	}
	return id
}
