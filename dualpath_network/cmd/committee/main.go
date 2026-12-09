// committee prepares BLS registration calldata without broadcasting transactions.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"
)

const registryABI = `[{"type":"function","name":"registrationDigest","stateMutability":"view","inputs":[{"name":"registrant","type":"address"},{"name":"key","type":"bytes"}],"outputs":[{"type":"bytes32"}]},{"type":"function","name":"register","stateMutability":"payable","inputs":[{"name":"key","type":"bytes"},{"name":"pop","type":"bytes"},{"name":"bindingProof","type":"bytes"}],"outputs":[]}]`

func main() {
	mode := flag.String("mode", "registration", "keygen or registration")
	out := flag.String("out", "", "new private IKM file (keygen only)")
	keyEnv := flag.String("key-env", "DUALPATH_BLS_IKM", "hex IKM environment variable")
	rpcURL := flag.String("rpc", "", "source RPC")
	registry := flag.String("registry", "", "CommitteeRegistry address")
	identity := flag.String("identity", "", "ECDSA identity sending registration")
	flag.Parse()
	if e := run(*mode, *out, *keyEnv, *rpcURL, *registry, *identity); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(mode, out, keyEnv, rpcURL, registry, identity string) error {
	if mode == "keygen" {
		if out == "" {
			return fmt.Errorf("-out is required; secrets are never printed")
		}
		seed := make([]byte, 32)
		if _, e := rand.Read(seed); e != nil {
			return e
		}
		f, e := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.WriteString(hex.EncodeToString(seed) + "\n")
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		pk, e := bls.PublicKey(seed)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"publicKey": "0x" + hex.EncodeToString(pk), "privateIKMFile": out})
	}
	if mode != "registration" {
		return fmt.Errorf("unknown mode")
	}
	if !common.IsHexAddress(registry) || !common.IsHexAddress(identity) || common.HexToAddress(registry) == (common.Address{}) || common.HexToAddress(identity) == (common.Address{}) {
		return fmt.Errorf("valid registry and identity addresses are required")
	}
	seed, e := hex.DecodeString(strings.TrimSpace(strings.TrimPrefix(os.Getenv(keyEnv), "0x")))
	if e != nil || len(seed) < 32 {
		return fmt.Errorf("missing or invalid IKM environment variable")
	}
	pk, e := bls.PublicKey(seed)
	if e != nil {
		return e
	}
	encoded, e := bls.PublicKeyEIP(pk)
	if e != nil {
		return e
	}
	pop, e := bls.Possession(seed)
	if e != nil {
		return e
	}
	popEIP, e := bls.SignatureEIP(pop)
	if e != nil {
		return e
	}
	a, e := abi.JSON(bytes.NewBufferString(registryABI))
	if e != nil {
		return e
	}
	client, e := ethclient.Dial(rpcURL)
	if e != nil {
		return e
	}
	defer client.Close()
	to := common.HexToAddress(registry)
	from := common.HexToAddress(identity)
	data, e := a.Pack("registrationDigest", from, encoded)
	if e != nil {
		return e
	}
	result, e := client.CallContract(context.Background(), ethereum.CallMsg{To: &to, Data: data}, nil)
	if e != nil {
		return e
	}
	values, e := a.Unpack("registrationDigest", result)
	if e != nil {
		return e
	}
	digest := values[0].([32]byte)
	sig, e := bls.Sign(seed, digest[:])
	if e != nil {
		return e
	}
	binding, e := bls.SignatureEIP(sig)
	if e != nil {
		return e
	}
	calldata, e := a.Pack("register", encoded, popEIP, binding)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"from": from.Hex(), "to": to.Hex(), "data": "0x" + hex.EncodeToString(calldata), "publicKey": "0x" + hex.EncodeToString(pk), "note": "Set transaction value to at least minimumStake(); calldata is bound to this chain, registry, and from address. Nothing was broadcast."})
}
