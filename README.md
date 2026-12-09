# DualPath source repository

Code for the paper **"DualPath: Fast and Verifiable Cross-Chain Transfers via
Fulfillment–Settlement Decoupling"**.

DualPath separates user-facing fulfillment from asynchronous internal settlement. A
source-chain contract escrows an order's funds, an agent-elected solver advances its own
liquidity on the destination chain, and a threshold-signed settlement certificate over the
matching source lock and destination fill releases the escrow.

## Layout

```
sourcechain/          contracts/            OrderBook, AccountableVerifier,
                                            CommitteeRegistry, SolverRegistry,
                                            AccountabilityManager, CertificateV2,
                                            BLS12381, MultiSigGovernor
                      out/                  compiled artifacts (Foundry)
                      foundry.toml          solc 0.8.28, evm_version = prague
destinationchain/     contracts/            FillVault
                      out/                  compiled artifacts
                      foundry.toml
dualpath_network/     Go node: solver agent, validator network, certificate
                      aggregation, batch settlement, integration tests
governance/           CLI for the source-chain multisignature authority
```

The compiled artifacts are committed so the integration tests run without a build step.

## Requirements

| Component | Version |
|---|---|
| Go | 1.25.0 |
| Solidity | 0.8.28 (optimiser 200 runs + viaIR) |
| Foundry (optional, to rebuild artifacts) | recent `forge` |
| Hardhat (optional, for the TS test harness) | 3.18.1 |
| Node.js | ≥ 22.13 (required by Hardhat 3) |
| go-ethereum | v1.17.3 |
| blst | v0.3.16 |

The source-chain contracts use the EIP-2537 precompiles, so the chain under test must use
the **Prague** hardfork (or later) for BLS verification.

## Build and test

```bash
# node
cd dualpath_network
go build ./...
go vet ./...
go test ./...                        # unit tests, no chain required
go test -tags integration ./...      # deploys the bytecode on a simulated backend

# recompile the contracts (optional; artifacts are already committed)
cd sourcechain && forge build
cd ../destinationchain && forge build
```

The integration suite exercises the settlement, refund, batch and certificate paths
described in Sections 6 and 7.6 of the paper, and loads artifacts from
`../sourcechain/out` and `../destinationchain/out` (override the root with
`DLP_REPO_ROOT`).

## Properties implemented in this snapshot

- one state word per order; settlement and refund consume the same word, so an order pays
  out at most once;
- settlement certificates carry a signer bitmap, and equivocation evidence is submitted to
  a separate entry point;
- the solver agent bounds its own commitment from the order's cluster and route state; a
  deterministic guard re-checks cash, gas, deadline and exposure before any claim;
- the election is off chain, so the certificate itself names the beneficiary.

## Citation

```bibtex
@inproceedings{li2026dualpath,
  title     = {DualPath: Fast and Verifiable Cross-Chain Transfers via
               Fulfillment--Settlement Decoupling},
  author    = {Li, Huihao and Shen, Tingda and Wu, Hao and Liu, Yu and Zhang, Lin and Zhu, Konglin},
  year      = {2026}
}
```
