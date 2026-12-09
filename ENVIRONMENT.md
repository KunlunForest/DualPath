# 开发环境版本

> 2026-12-09（V2 / 无状态订单模型）

## 运行时

| 组件 | 版本 |
|------|------|
| Go | 1.25.0 |
| Node.js | ≥ 22.13（Hardhat 3 要求） |
| Solidity | 0.8.28（optimizer 200 runs + viaIR） |
| Foundry | 用于 `forge build` 生成 `out/` 产物 |
| Hardhat | 3.18.1（可选，TS 测试框架） |
| go-ethereum | v1.17.3 |
| blst | v0.3.16 |
| modernc.org/sqlite | v1.29.5 |

## 链配置要求

- 源链合约使用 **EIP-2537** 预编译做 BLS 聚合校验，因此链或本地节点必须启用 **Prague** 及之后的硬分叉（`sourcechain/foundry.toml` 已设 `evm_version = 'prague'`）；
- 本地评估使用两条独立链（源链 / 目标链），以固定出块间隔运行；
- 编译产物已提交在 `sourcechain/out` 与 `destinationchain/out`，集成测试直接读取，无需先编译。

## 目录

```
sourcechain/contracts/        OrderBook、AccountableVerifier、CommitteeRegistry、
                             SolverRegistry、AccountabilityManager、CertificateV2、
                             BLS12381、MultiSigGovernor
sourcechain/out/             Foundry 编译产物
destinationchain/contracts/  FillVault
destinationchain/out/        编译产物
dualpath_network/            Go 节点（solver agent、validator network、证书聚合、批量结算）
governance/                  源链多签治理 CLI
```

## 构建与测试

```bash
cd dualpath_network
go build ./...
go vet ./...
go test ./...                     # 不需要链的单元测试
go test -tags integration ./...   # 部署字节码到模拟后端，覆盖结算/退款/批量/证书路径
```

若要重新编译合约：

```bash
cd sourcechain && forge build
cd ../destinationchain && forge build
```
