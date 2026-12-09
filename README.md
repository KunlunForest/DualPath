# DualPath source repository

Code for the paper **"DualPath: Fast and Verifiable Cross-Chain Transfers via
Fulfillment–Settlement Decoupling"**.

DualPath separates user-facing fulfillment from asynchronous internal settlement. A
source-chain contract escrows an order's funds, an agent-elected solver advances its own
liquidity on the destination chain, and a threshold-signed settlement certificate over the
matching source lock and destination fill releases the escrow.

## Layout

```
contracts_on_source_chain/   OrderBook, AccountableVerifier, CommitteeRegistry,
                             SolverRegistry, AccountabilityManager, CertificateV2,
                             BLS12381, MultiSigGovernor
contracts_on_target_chain/   FillVault
dualpath_network/            Go node: solver agent, validator network, certificate
                             aggregation, batch settlement, integration tests
governance/                  CLI for the source-chain multisignature authority
```

## Requirements

| Component | Version |
|---|---|
| Go | 1.25.0 |
| Solidity | 0.8.28 (optimiser + viaIR) |
| Hardhat | 3.18.1 |
| go-ethereum | v1.17.3 |
| Node.js | ≥ 22.13 (required by Hardhat 3) |

The contracts use the EIP-2537 precompiles, so a chain configured with the **Prague**
hardfork (or later) is required for BLS verification.

## Build and test

```bash
# contracts: compile with the local Hardhat project that imports these sources
# network node
cd dualpath_network
go build ./...
go vet ./...

# integration tests (deploy the bytecode on a simulated backend)
go test -tags integration ./...
```

The integration suite exercises the settlement, refund, batch and certificate paths
described in Sections 6 and 7.6 of the paper.

## Notes

- The node keeps one state word per order; settlement and refund consume the same word,
  so an order pays out once.
- Settlement certificates carry a signer bitmap; accountability evidence for equivocation
  is submitted to a separate entry point.
- Untagged (`go test ./...`) runs only the unit tests that need no chain.

## Citation

```bibtex
@inproceedings{li2026dualpath,
  title     = {DualPath: Fast and Verifiable Cross-Chain Transfers via
               Fulfillment--Settlement Decoupling},
  author    = {Li, Huihao and Shen, Tingda and Wu, Hao and Liu, Yu and Zhang, Lin and Zhu, Konglin},
  year      = {2026}
}
```
