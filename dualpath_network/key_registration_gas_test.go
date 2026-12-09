//go:build integration

package main

import (
	"bytes"
	"math/big"
	"testing"

	bls "cross-chain/solver_validator/internal/bls"
	"github.com/ethereum/go-ethereum/common"
)

func TestRegisteredKeyStorageAndCost(t *testing.T) {
	f := newCommitteeEVM(t)
	registry := f.deploy("CommitteeRegistry", eth, big.NewInt(3600))
	if len(f.call(registry, "publicKeys", f.address(1))[0].([]byte)) != 0 {
		t.Fatal("unknown identity has a key")
	}
	var members []common.Address
	var registered [][]byte
	var registrationGas uint64
	for i := 1; i <= 4; i++ {
		ikm := bytes.Repeat([]byte{byte(40 + i)}, 32)
		pk, _ := bls.PublicKey(ikm)
		key, _ := bls.PublicKeyEIP(pk)
		pop, _ := bls.Possession(ikm)
		popEIP, _ := bls.SignatureEIP(pop)
		digest := f.call(registry, "registrationDigest", f.address(i), key)[0].([32]byte)
		sig, _ := bls.Sign(ikm, digest[:])
		binding, _ := bls.SignatureEIP(sig)
		r := f.tx(registry, i, eth, "register", key, popEIP, binding)
		registrationGas += r.GasUsed
		if i == 1 {
			t.Logf("firstRegistration=%d", r.GasUsed)
		}
		if !bytes.Equal(f.call(registry, "publicKeys", f.address(i))[0].([]byte), key) {
			t.Fatal("registered key round trip failed")
		}
		f.reject(registry, i, eth, "register", key, popEIP, binding)
		members = append(members, f.address(i))
		registered = append(registered, key)
	}
	epoch := f.tx(registry, 0, nil, "createEpoch", members, uint16(3), uint16(1), common.HexToHash("0xabc"))
	t.Logf("registrationTotal=%d epochCreate=%d combined=%d", registrationGas, epoch.GasUsed, registrationGas+epoch.GasUsed)
	// Rotation, arbitrary callers, and adding stake cannot mutate registered keys.
	f.tx(registry, 1, eth, "addStake")
	f.tx(registry, 0, nil, "createEpoch", members, uint16(3), uint16(1), common.HexToHash("0xdef"))
	for i, key := range registered {
		oldMember := f.call(registry, "member", big.NewInt(1), big.NewInt(int64(i)))
		newMember := f.call(registry, "member", big.NewInt(2), big.NewInt(int64(i)))
		if !bytes.Equal(oldMember[1].([]byte), key) || !bytes.Equal(newMember[1].([]byte), key) {
			t.Fatal("key changed across epoch rotation")
		}
	}
}
