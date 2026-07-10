package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// ========== Config ==========

type GovConfig struct {
	RpcURL    string            `json:"rpcUrl"`
	ChainID   int64             `json:"chainId"`
	MultiSig  string            `json:"multiSig"`
	Contracts map[string]string `json:"contracts"`
}

func loadConfig() *GovConfig {
	cfg := &GovConfig{RpcURL: "http://127.0.0.1:8545", ChainID: 31337}
	data, err := os.ReadFile(".governance.json")
	if err != nil {
		return cfg
	}
	json.Unmarshal(data, cfg)
	if u := os.Getenv("RPC_URL"); u != "" {
		cfg.RpcURL = u
	}
	if m := os.Getenv("MULTISIG"); m != "" {
		cfg.MultiSig = m
	}
	return cfg
}

// ========== Helpers ==========

func getPrivateKey() (*ecdsa.PrivateKey, common.Address) {
	pkHex := os.Getenv("PRIVATE_KEY")
	if pkHex == "" {
		fatal("PRIVATE_KEY env var is required")
	}
	pk, err := crypto.HexToECDSA(strings.TrimPrefix(pkHex, "0x"))
	if err != nil {
		fatal("invalid PRIVATE_KEY: %v", err)
	}
	return pk, crypto.PubkeyToAddress(pk.PublicKey)
}

func connectClient(cfg *GovConfig) *ethclient.Client {
	client, err := ethclient.Dial(cfg.RpcURL)
	if err != nil {
		fatal("connect RPC: %v", err)
	}
	return client
}

func getChainID(cfg *GovConfig) *big.Int {
	return big.NewInt(cfg.ChainID)
}

func loadABI(name string) abi.ABI {
	paths := []string{
		fmt.Sprintf("abi/%s.abi", name),
		fmt.Sprintf("../solver_service/abi/%s.abi", name),
		fmt.Sprintf("../sourcechain/artifacts/contracts/%s.sol/%s.json", name, name),
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		// Try Hardhat artifact format first
		var artifact struct {
			ABI json.RawMessage `json:"abi"`
		}
		if json.Unmarshal(data, &artifact) == nil && len(artifact.ABI) > 0 {
			parsed, err := abi.JSON(strings.NewReader(string(artifact.ABI)))
			if err == nil {
				return parsed
			}
		}
		// Try raw ABI format
		parsed, err := abi.JSON(strings.NewReader(string(data)))
		if err == nil {
			return parsed
		}
	}
	fatal("cannot load ABI for %s", name)
	return abi.ABI{}
}

func multiSigABI() abi.ABI {
	return loadABI("MultiSigGovernor")
}

func sendTx(client *ethclient.Client, pk *ecdsa.PrivateKey, chainID *big.Int, to common.Address, value *big.Int, data []byte) common.Hash {
	from := crypto.PubkeyToAddress(pk.PublicKey)
	nonce, err := client.PendingNonceAt(context.Background(), from)
	if err != nil {
		fatal("get nonce: %v", err)
	}
	gasPrice, err := client.SuggestGasPrice(context.Background())
	if err != nil {
		gasPrice = big.NewInt(50_000_000_000)
	}
	gasLimit := uint64(300_000)
	if len(data) > 0 {
		gasLimit = uint64(len(data)*100 + 100_000)
	}
	if gasLimit > 1_000_000 {
		gasLimit = 1_000_000
	}
	tx := types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		GasPrice: gasPrice,
		Gas:      gasLimit,
		To:       &to,
		Value:    value,
		Data:     data,
	})
	signer := types.LatestSignerForChainID(chainID)
	signed, err := types.SignTx(tx, signer, pk)
	if err != nil {
		fatal("sign tx: %v", err)
	}
	if err := client.SendTransaction(context.Background(), signed); err != nil {
		fatal("send tx: %v", err)
	}
	fmt.Printf("  Tx: %s\n", signed.Hash().Hex())
	return signed.Hash()
}

func waitTx(client *ethclient.Client, txHash common.Hash) *types.Receipt {
	for i := 0; i < 60; i++ {
		receipt, err := client.TransactionReceipt(context.Background(), txHash)
		if err == nil {
			return receipt
		}
		time.Sleep(2 * time.Second)
	}
	fatal("tx not confirmed: %s", txHash.Hex())
	return nil
}

func callContract(client *ethclient.Client, to common.Address, contractABI abi.ABI, method string, args ...interface{}) []interface{} {
	data, err := contractABI.Pack(method, args...)
	if err != nil {
		fatal("pack %s: %v", method, err)
	}
	msg := ethereum.CallMsg{To: &to, Data: data}
	result, err := client.CallContract(context.Background(), msg, nil)
	if err != nil {
		fatal("call %s: %v", method, err)
	}
	out, err := contractABI.Unpack(method, result)
	if err != nil {
		fatal("unpack %s: %v", method, err)
	}
	return out
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", args...)
	os.Exit(1)
}

// ========== Commands ==========

func cmdStatus(cfg *GovConfig, client *ethclient.Client) {
	abiMS := multiSigABI()
	addr := common.HexToAddress(cfg.MultiSig)

	ownerCount := callContract(client, addr, abiMS, "getOwnerCount")[0].(*big.Int)
	owners := callContract(client, addr, abiMS, "getOwners")[0].([]common.Address)
	threshold := callContract(client, addr, abiMS, "threshold")[0].(*big.Int)
	nonce := callContract(client, addr, abiMS, "nonce")[0].(*big.Int)

	fmt.Println(strings.Repeat("━", 50))
	fmt.Printf("  MultiSigGovernor\n")
	fmt.Println(strings.Repeat("━", 50))
	fmt.Printf("  Address:   %s\n", cfg.MultiSig)
	fmt.Printf("  Owners:    %d (threshold %d/%d)\n", ownerCount, threshold, ownerCount)
	for _, o := range owners {
		active := callContract(client, addr, abiMS, "isOwner", o)[0].(bool)
		mark := "✗"
		if active {
			mark = "✓"
		}
		fmt.Printf("    [%s] %s\n", mark, o.Hex())
	}
	fmt.Printf("  Proposals: %d total\n", nonce)

	if len(cfg.Contracts) > 0 {
		fmt.Println("  " + strings.Repeat("─", 46))
		fmt.Println("  Governed Contracts:")
		for name, caddr := range cfg.Contracts {
			synced := "?"
			a := abiMS // reuse but it's actually the governed contract ABI we need
			_ = a
			fmt.Printf("    [%s] %s: %s\n", synced, name, caddr)
		}
	}
	fmt.Println(strings.Repeat("━", 50))
}

func cmdPropose(cfg *GovConfig, client *ethclient.Client, pk *ecdsa.PrivateKey, contractName, funcName string, args []string) {
	chainID := getChainID(cfg)
	op, ok := knownOps[funcName]
	if !ok {
		fmt.Fprintf(os.Stderr, "Unknown function: %s\n", funcName)
		fmt.Fprintf(os.Stderr, "Known: ")
		for k := range knownOps {
			fmt.Fprintf(os.Stderr, "%s ", k)
		}
		fmt.Fprintln(os.Stderr)
		os.Exit(1)
	}

	targetContract := op.contract
	if targetContract == "*" {
		targetContract = contractName
	}
	targetAddr, ok := cfg.Contracts[targetContract]
	if !ok {
		fatal("contract %s not in config", targetContract)
	}

	// Parse args based on signature
	parsedArgs, err := parseArgs(args, op.signature)
	if err != nil {
		fatal("parse args: %v", err)
	}

	// Load governed contract ABI and encode calldata
	govABI := loadABI(targetContract)
	calldata, err := govABI.Pack(funcName, parsedArgs...)
	if err != nil {
		fatal("encode %s: %v", funcName, err)
	}

	desc := os.Getenv("DESCRIPTION")
	if desc == "" {
		desc = fmt.Sprintf("[%s] %s", funcName, strings.Join(args, " "))
	}

	fmt.Printf("Target:      %s (%s)\n", targetContract, targetAddr)
	fmt.Printf("Function:    %s\n", op.signature)
	fmt.Printf("Arguments:   %s\n", strings.Join(args, ", "))
	fmt.Printf("Description: %s\n\n", desc)

	// Submit proposal to MultiSig
	abiMS := multiSigABI()
	msigAddr := common.HexToAddress(cfg.MultiSig)
	data, _ := abiMS.Pack("submitProposal",
		[]common.Address{common.HexToAddress(targetAddr)},
		[]*big.Int{big.NewInt(0)},
		[][]byte{calldata},
		desc,
	)

	txHash := sendTx(client, pk, chainID, msigAddr, big.NewInt(0), data)
	waitTx(client, txHash)

	nonce := callContract(client, msigAddr, abiMS, "nonce")[0].(*big.Int)
	fmt.Printf("Proposal submitted! ID: %d\n", new(big.Int).Sub(nonce, big.NewInt(1)))
}

func cmdSign(cfg *GovConfig, client *ethclient.Client, pk *ecdsa.PrivateKey, proposalID *big.Int) {
	chainID := getChainID(cfg)
	abiMS := multiSigABI()
	addr := common.HexToAddress(cfg.MultiSig)
	data, _ := abiMS.Pack("confirmProposal", proposalID)
	txHash := sendTx(client, pk, chainID, addr, big.NewInt(0), data)
	waitTx(client, txHash)
	fmt.Printf("Confirmed proposal %d\n", proposalID)
}

func cmdRevoke(cfg *GovConfig, client *ethclient.Client, pk *ecdsa.PrivateKey, proposalID *big.Int) {
	chainID := getChainID(cfg)
	abiMS := multiSigABI()
	addr := common.HexToAddress(cfg.MultiSig)
	data, _ := abiMS.Pack("revokeConfirmation", proposalID)
	txHash := sendTx(client, pk, chainID, addr, big.NewInt(0), data)
	waitTx(client, txHash)
	fmt.Printf("Revoked confirmation for proposal %d\n", proposalID)
}

func cmdExecute(cfg *GovConfig, client *ethclient.Client, pk *ecdsa.PrivateKey, proposalID *big.Int) {
	chainID := getChainID(cfg)
	abiMS := multiSigABI()
	addr := common.HexToAddress(cfg.MultiSig)
	data, _ := abiMS.Pack("executeProposal", proposalID)
	txHash := sendTx(client, pk, chainID, addr, big.NewInt(0), data)
	waitTx(client, txHash)
	fmt.Printf("Executed proposal %d\n", proposalID)
}

func cmdList(cfg *GovConfig, client *ethclient.Client, showAll bool) {
	abiMS := multiSigABI()
	addr := common.HexToAddress(cfg.MultiSig)

	total := callContract(client, addr, abiMS, "getProposalCount")[0].(*big.Int)
	threshold := callContract(client, addr, abiMS, "threshold")[0].(*big.Int)

	fmt.Printf("Proposals (%d total):\n\n", total)
	if total.Sign() == 0 {
		fmt.Println("  No proposals yet.")
		return
	}

	for i := int64(0); i < total.Int64(); i++ {
		id := big.NewInt(i)
		p := callContract(client, addr, abiMS, "getProposal", id)
		if len(p) < 6 {
			continue
		}
		executed := p[5].(bool)
		count := callContract(client, addr, abiMS, "confirmationCounts", id)[0].(*big.Int)
		desc := p[3].(string)

		if !showAll && executed {
			continue
		}

		status := fmt.Sprintf("%d/%d sigs", count, threshold)
		if executed {
			status = "EXECUTED"
		}
		if len(desc) > 60 {
			desc = desc[:57] + "..."
		}

		createdAt := p[4].(*big.Int)
		ts := time.Unix(createdAt.Int64(), 0).Format("2006-01-02 15:04")
		fmt.Printf("  #%d  [%s]  %s  %s\n", i, status, ts, desc)
	}
}

func cmdShow(cfg *GovConfig, client *ethclient.Client, proposalID *big.Int) {
	abiMS := multiSigABI()
	addr := common.HexToAddress(cfg.MultiSig)

	threshold := callContract(client, addr, abiMS, "threshold")[0].(*big.Int)
	p := callContract(client, addr, abiMS, "getProposal", proposalID)
	targets := p[0].([]common.Address)
	values := p[1].([]*big.Int)
	calldatas := p[2].([][]byte)
	desc := p[3].(string)
	createdAt := p[4].(*big.Int)
	executed := p[5].(bool)

	count := callContract(client, addr, abiMS, "confirmationCounts", proposalID)[0].(*big.Int)
	owners := callContract(client, addr, abiMS, "getOwners")[0].([]common.Address)
	var confirmedBy []string
	for _, o := range owners {
		c := callContract(client, addr, abiMS, "confirmations", proposalID, o)[0].(bool)
		if c {
			confirmedBy = append(confirmedBy, fmt.Sprintf("%.10s...", o.Hex()))
		}
	}

	status := "PENDING"
	if executed {
		status = "EXECUTED"
	}

	fmt.Println(strings.Repeat("━", 50))
	fmt.Printf("  Proposal #%d\n", proposalID)
	fmt.Println(strings.Repeat("━", 50))
	fmt.Printf("  Description:    %s\n", desc)
	fmt.Printf("  Created:        %s\n", time.Unix(createdAt.Int64(), 0).Format(time.RFC3339))
	fmt.Printf("  Status:         %s\n", status)
	fmt.Printf("  Confirmations:  %d/%d\n", count, threshold)
	fmt.Printf("  Confirmed by:   %s\n", strings.Join(confirmedBy, ", "))
	fmt.Printf("  Calls:          %d\n", len(targets))
	for i := range targets {
		fmt.Printf("    [%d] → %s  value: %d\n", i, targets[i].Hex(), values[i])
		// Try to decode calldata
		for name, caddr := range cfg.Contracts {
			if strings.EqualFold(caddr, targets[i].Hex()) {
				govABI := loadABI(name)
				method, err := govABI.MethodById(calldatas[i])
				if err == nil {
					decoded, err := method.Inputs.Unpack(calldatas[i][4:])
					if err == nil {
						fmt.Printf("          %s.%s(%v)\n", name, method.Name, decoded)
					}
				}
			}
		}
	}
	fmt.Println(strings.Repeat("━", 50))
}

func cmdAddOwner(cfg *GovConfig, client *ethclient.Client, pk *ecdsa.PrivateKey, newOwner string) {
	chainID := getChainID(cfg)
	abiMS := multiSigABI()
	msigAddr := common.HexToAddress(cfg.MultiSig)

	calldata, _ := abiMS.Pack("addOwner", common.HexToAddress(newOwner))
	data, _ := abiMS.Pack("submitProposal",
		[]common.Address{msigAddr},
		[]*big.Int{big.NewInt(0)},
		[][]byte{calldata},
		fmt.Sprintf("Add owner: %s", newOwner),
	)

	txHash := sendTx(client, pk, chainID, msigAddr, big.NewInt(0), data)
	waitTx(client, txHash)
	fmt.Printf("Proposed to add owner: %s\n", newOwner)
}

func cmdRemoveOwner(cfg *GovConfig, client *ethclient.Client, pk *ecdsa.PrivateKey, owner string) {
	chainID := getChainID(cfg)
	abiMS := multiSigABI()
	msigAddr := common.HexToAddress(cfg.MultiSig)

	calldata, _ := abiMS.Pack("removeOwner", common.HexToAddress(owner))
	data, _ := abiMS.Pack("submitProposal",
		[]common.Address{msigAddr},
		[]*big.Int{big.NewInt(0)},
		[][]byte{calldata},
		fmt.Sprintf("Remove owner: %s", owner),
	)

	txHash := sendTx(client, pk, chainID, msigAddr, big.NewInt(0), data)
	waitTx(client, txHash)
	fmt.Printf("Proposed to remove owner: %s\n", owner)
}

func cmdSetThreshold(cfg *GovConfig, client *ethclient.Client, pk *ecdsa.PrivateKey, n *big.Int) {
	chainID := getChainID(cfg)
	abiMS := multiSigABI()
	msigAddr := common.HexToAddress(cfg.MultiSig)

	calldata, _ := abiMS.Pack("changeThreshold", n)
	data, _ := abiMS.Pack("submitProposal",
		[]common.Address{msigAddr},
		[]*big.Int{big.NewInt(0)},
		[][]byte{calldata},
		fmt.Sprintf("Change threshold to %d", n),
	)

	txHash := sendTx(client, pk, chainID, msigAddr, big.NewInt(0), data)
	waitTx(client, txHash)
	fmt.Printf("Proposed to change threshold to %d\n", n)
}

func cmdMigrate(cfg *GovConfig, client *ethclient.Client, pk *ecdsa.PrivateKey) {
	chainID := getChainID(cfg)
	from := crypto.PubkeyToAddress(pk.PublicKey)

	fmt.Println("Migrating governance to MultiSig...")
	fmt.Printf("  MultiSig: %s\n\n", cfg.MultiSig)

	for name, caddr := range cfg.Contracts {
		govABI := loadABI(name)
		addr := common.HexToAddress(caddr)

		// Read current governance
		data, _ := govABI.Pack("governance")
		result, err := client.CallContract(context.Background(), ethereum.CallMsg{To: &addr, Data: data}, nil)
		if err != nil {
			fmt.Printf("  %s: no governance(), skipping\n", name)
			continue
		}
		currentGov := common.BytesToAddress(result)

		if strings.EqualFold(currentGov.Hex(), cfg.MultiSig) {
			fmt.Printf("  %s: already MultiSig, skipping\n", name)
			continue
		}

		// Check sender is current governance
		if !strings.EqualFold(currentGov.Hex(), from.Hex()) {
			fmt.Printf("  %s: sender %s is not current governance %s, skipping\n", name, from.Hex(), currentGov.Hex())
			continue
		}

		calldata, _ := govABI.Pack("transferGovernance", common.HexToAddress(cfg.MultiSig))
		txHash := sendTx(client, pk, chainID, addr, big.NewInt(0), calldata)
		waitTx(client, txHash)
		fmt.Printf("  %s: %s → %s ✓\n", name, currentGov.Hex(), cfg.MultiSig)
	}
	fmt.Println("\nDone. Run 'status' to verify.")
}

// ========== Known Operations ==========

type knownOp struct {
	contract  string
	signature string
}

var knownOps = map[string]knownOp{
	"addValidator":            {"ThresholdSigVerifier", "addValidator(address)"},
	"removeValidator":         {"ThresholdSigVerifier", "removeValidator(address)"},
	"updateThreshold":         {"ThresholdSigVerifier", "updateThreshold(uint256)"},
	"slash":                   {"SolverRegistry", "slash(address,uint256,uint256)"},
	"updateConfig":            {"SolverRegistry", "updateConfig(uint256,uint256,uint256)"},
	"setOrderBook":            {"SolverRegistry", "setOrderBook(address)"},
	"updateFeeParams":         {"OrderBook", "updateFeeParams(uint256,uint256,uint256,uint256)"},
	"setChainRiskParams":      {"OrderBook", "setChainRiskParams(uint256,uint8,uint256)"},
	"setChainRiskParamsBatch": {"OrderBook", "setChainRiskParamsBatch(uint256[],uint8[],uint256[])"},
	"updateSettlementVerifier":{"OrderBook", "updateSettlementVerifier(address)"},
	"transferGovernance":      {"*", "transferGovernance(address)"},
}

// ========== Arg Parser ==========

func parseArgs(args []string, signature string) ([]interface{}, error) {
	// Extract types from signature like "slash(address,uint256,uint256)"
	start := strings.Index(signature, "(")
	end := strings.Index(signature, ")")
	if start < 0 || end < 0 {
		return nil, fmt.Errorf("invalid signature: %s", signature)
	}
	typesStr := signature[start+1 : end]
	if typesStr == "" {
		return nil, nil
	}
	types := strings.Split(typesStr, ",")
	for i := range types {
		types[i] = strings.TrimSpace(types[i])
	}

	if len(args) != len(types) {
		return nil, fmt.Errorf("expected %d args, got %d", len(types), len(args))
	}

	var result []interface{}
	for i, t := range types {
		v, err := parseOne(args[i], t)
		if err != nil {
			return nil, fmt.Errorf("arg %d (%s): %w", i, t, err)
		}
		result = append(result, v)
	}
	return result, nil
}

func parseOne(val, solType string) (interface{}, error) {
	switch {
	case solType == "address":
		if !common.IsHexAddress(val) {
			return nil, fmt.Errorf("invalid address: %s", val)
		}
		return common.HexToAddress(val), nil
	case strings.HasPrefix(solType, "uint") || strings.HasPrefix(solType, "int"):
		n := new(big.Int)
		if _, ok := n.SetString(val, 10); !ok {
			return nil, fmt.Errorf("invalid number: %s", val)
		}
		return n, nil
	case solType == "bool":
		switch strings.ToLower(val) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return nil, fmt.Errorf("invalid bool: %s", val)
		}
	case strings.HasPrefix(solType, "bytes"):
		if !strings.HasPrefix(val, "0x") {
			return nil, fmt.Errorf("bytes must be hex: %s", val)
		}
		return common.FromHex(val), nil
	case solType == "string":
		return val, nil
	default:
		return val, nil
	}
}

// ========== Main ==========

func main() {
	if len(os.Args) < 2 {
		printHelp()
		return
	}

	cmd := os.Args[1]
	cfg := loadConfig()
	client := connectClient(cfg)
	defer client.Close()

	pk, _ := getPrivateKey()

	switch cmd {
	case "status":
		cmdStatus(cfg, client)

	case "propose":
		if len(os.Args) < 4 {
			fatal("usage: propose <contract> <function> [args...]")
		}
		cmdPropose(cfg, client, pk, os.Args[2], os.Args[3], os.Args[4:])

	case "sign":
		if len(os.Args) < 3 {
			fatal("usage: sign <proposalId>")
		}
		id := new(big.Int)
		if _, ok := id.SetString(os.Args[2], 10); !ok {
			fatal("invalid proposal ID: %s", os.Args[2])
		}
		cmdSign(cfg, client, pk, id)

	case "revoke":
		if len(os.Args) < 3 {
			fatal("usage: revoke <proposalId>")
		}
		id := new(big.Int)
		if _, ok := id.SetString(os.Args[2], 10); !ok {
			fatal("invalid proposal ID: %s", os.Args[2])
		}
		cmdRevoke(cfg, client, pk, id)

	case "execute":
		if len(os.Args) < 3 {
			fatal("usage: execute <proposalId>")
		}
		id := new(big.Int)
		if _, ok := id.SetString(os.Args[2], 10); !ok {
			fatal("invalid proposal ID: %s", os.Args[2])
		}
		cmdExecute(cfg, client, pk, id)

	case "list":
		showAll := false
		for _, a := range os.Args[2:] {
			if a == "--all" {
				showAll = true
			}
		}
		cmdList(cfg, client, showAll)

	case "show":
		if len(os.Args) < 3 {
			fatal("usage: show <proposalId>")
		}
		id := new(big.Int)
		if _, ok := id.SetString(os.Args[2], 10); !ok {
			fatal("invalid proposal ID: %s", os.Args[2])
		}
		cmdShow(cfg, client, id)

	case "add-owner":
		if len(os.Args) < 3 {
			fatal("usage: add-owner <address>")
		}
		cmdAddOwner(cfg, client, pk, os.Args[2])

	case "remove-owner":
		if len(os.Args) < 3 {
			fatal("usage: remove-owner <address>")
		}
		cmdRemoveOwner(cfg, client, pk, os.Args[2])

	case "set-threshold":
		if len(os.Args) < 3 {
			fatal("usage: set-threshold <n>")
		}
		n := new(big.Int)
		if _, ok := n.SetString(os.Args[2], 10); !ok {
			fatal("invalid threshold: %s", os.Args[2])
		}
		cmdSetThreshold(cfg, client, pk, n)

	case "migrate":
		cmdMigrate(cfg, client, pk)

	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printHelp()
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Println(strings.TrimSpace(`
Governance CLI (Go) —— MultiSigGovernor 治理工具

用法:
  governance_cli <command> [args...]

命令:
  status                          查看多签状态
  propose <contract> <func> [...] 创建提案
  sign <proposalId>               确认提案
  revoke <proposalId>             撤销确认
  execute <proposalId>            执行提案
  list [--all]                    列出提案
  show <proposalId>               查看提案详情
  add-owner <address>             提议新增委员会成员
  remove-owner <address>          提议移除成员
  set-threshold <n>               提议修改门限
  migrate                         移交治理权到 MultiSig

已知操作:
  updateGroupPublicKey slash updateConfig setOrderBook
  updateFeeParams setChainRiskParams
  updateSettlementVerifier
  transferGovernance

示例:
  PRIVATE_KEY=0x... governance_cli status
  PRIVATE_KEY=0x... governance_cli propose OrderBook updateFeeParams 10 5 1000000000000000 500000000000000
  PRIVATE_KEY=0x... governance_cli propose OrderBook setChainRiskParams 137 3 300
  PRIVATE_KEY=0x... governance_cli propose BLSThresholdVerifier updateGroupPublicKey 0x<256_bytes_hex>
  PRIVATE_KEY=0x... governance_cli sign 0
  PRIVATE_KEY=0x... governance_cli execute 0
  PRIVATE_KEY=0x... governance_cli migrate

环境变量:
  PRIVATE_KEY  (必需)  签名者私钥
  RPC_URL      (可选)  RPC 端点
  MULTISIG     (可选)  MultiSigGovernor 地址
  DESCRIPTION  (可选)  提案描述
`))
}

