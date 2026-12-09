# 开发环境版本

> 2026-12-09（V2 / 无状态订单模型）

## 运行时

| 组件 | 版本 |
|------|------|
| Go | 1.25.0 |
| Node.js | ≥ 22.13（Hardhat 3 要求） |
| Solidity | 0.8.28（optimizer 200 runs + viaIR） |
| Hardhat | 3.18.1 |
| go-ethereum | v1.17.3 |
| blst | v0.3.16 |
| modernc.org/sqlite | v1.29.5 |

## 链配置要求

- 合约使用 **EIP-2537** 预编译做 BLS 聚合校验，因此链或本地节点必须启用 **Prague** 及之后的硬分叉；
- 本地评估使用两条独立链（源链 / 目标链），以固定出块间隔运行；合约编译产物供 `dualpath_network` 的 `abi/` 与集成测试使用。

## 目录

```
contracts_on_source_chain/   源链合约（含 OrderBook、AccountableVerifier、
                             CommitteeRegistry、SolverRegistry、AccountabilityManager、
                             CertificateV2、BLS12381、MultiSigGovernor）
contracts_on_target_chain/   目标链 FillVault
dualpath_network/            Go 节点（solver agent、validator network、证书聚合、批量结算）
governance/                  源链多签治理 CLI
```

## 构建与测试

```bash
cd dualpath_network
go build ./...
go vet ./...
go test -tags integration ./...   # 部署字节码到模拟后端，覆盖结算/退款/批量/证书路径
```

不带 `-tags integration` 的 `go test ./...` 只跑不需要链的单元测试。
