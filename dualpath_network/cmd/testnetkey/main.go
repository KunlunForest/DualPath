// Command testnetkey creates a dedicated EOA for the public-testnet latency run.
//
// It writes the key to a 0600 file and prints only the address, so the secret never
// has to appear in a terminal transcript. Re-running with an existing file is a
// no-op that just prints the address again.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

func main() {
	out := flag.String("out", "sepolia-deployer.key", "path to the private key file")
	flag.Parse()

	if raw, err := os.ReadFile(*out); err == nil {
		key, err := crypto.HexToECDSA(strings.TrimPrefix(strings.TrimSpace(string(raw)), "0x"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "existing key file is unreadable: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("address %s\n", crypto.PubkeyToAddress(key.PublicKey).Hex())
		fmt.Printf("keyfile %s (unchanged)\n", *out)
		return
	}

	key, err := crypto.GenerateKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate: %v\n", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil && filepath.Dir(*out) != "." {
		fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, []byte(hex.EncodeToString(crypto.FromECDSA(key))), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("address %s\n", crypto.PubkeyToAddress(key.PublicKey).Hex())
	fmt.Printf("keyfile %s (0600, new)\n", *out)
}
