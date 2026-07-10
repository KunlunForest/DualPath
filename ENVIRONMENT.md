# 开发环境版本

> 2026-07-09

## 运行时

| 组件 | 版本 |
|------|------|
| Node.js | v22.11.0 |
| Go | 1.25.0 |

## 合约编译

| 组件 | 版本 |
|------|------|
| Solidity | 0.8.28 |
| Hardhat | 2.22.19 |
| TypeScript | 5.3.3 |
| go-ethereum | v1.17.3 |

> Hardhat 2.x 而非 3.x：3.x 要求 Node.js ≥ 22.13.0。所有 npm 包使用精确版本号，不会自动升级。

## 项目结构

```
sourcechain/node_modules/
targetchain/node_modules → ../sourcechain/node_modules   # symlink
```

`npm install` 只需在 `sourcechain/` 执行。

## 链配置

### Flash Security Bridge

| 参数 | sourcechain | targetchain |
|------|------------|-------------|
| 角色 | 源链（OrderBook, SolverRegistry, ThresholdSigVerifier） | 目标链（FillVault 纯流动性池） |
| Chain ID | 31337 | 31338 |
| 出块模式 | `auto: false`（见下方说明） | `auto: false`（见下方说明） |
| 出块间隔 | 12s（固定，外部 evm_mine 驱动） | 12s（固定，外部 evm_mine 驱动） |
| Block Gas Limit | 30,000,000 | 默认 |
| Solidity | 0.8.28 (viaIR + optimizer 200 runs) | 0.8.28 (viaIR + optimizer 200 runs) |
| 端口 | 8545 | 8546 |

### Controlled Experiment（对照实验）

| 参数 | test1 | test2 |
|------|-------|-------|
| 角色 | 源链 | 目标链 |
| Chain ID | 31339 | 31340 |
| 出块模式 | `auto: false`（见下方说明） | `auto: false`（见下方说明） |
| 出块间隔 | 12s（固定，外部 evm_mine 驱动） | 12s（固定，外部 evm_mine 驱动） |
| Solidity | 0.8.28 (viaIR) | 0.8.28 (viaIR) |
| 端口 | 8545 | 8546 |
| 部署合约 | SpokePool, HubPool, Committee, Sender, PaymentChannel, ExchangeLock, TransferBurn | SpokePool, Receiver, DASVerifier, BufferPool, BridgeContract, ExchangeUnlock, TransferMint |

### 出块模式说明

所有链统一使用 `auto: false`（手动出块）+ 外部 `evm_mine` 每 12s 驱动一次出块。

**为什么不用 `auto: true`？**

Hardhat 的 `auto: true` 在有 pending 交易时**立即出块**（按需出块），`interval` 只控制空闲时的空块间隔。这意味着：
- 交易被提交 → 立即出块（不等待 interval）
- 没有交易 → 每 interval 出一个空块

这导致跨链实验中的区块间隔**不可预测**——交易密集时段块可以 1-2s 出一个，无法反映真实链的固定出块开销。

**固定 12s 方案**：

```typescript
// hardhat.config.ts
mining: {
  auto: false,   // 关闭自动出块
  interval: 0,
}
```

实验脚本在启动 Hardhat 节点后，运行后台进程每 12s 调用 `evm_mine`：

```bash
(
  while true; do
    sleep 12
    curl ... -d '{"method":"evm_mine",...}' localhost:8545
    curl ... -d '{"method":"evm_mine",...}' localhost:8546
  done
) &
MINING_PID=$!
```

两条链**独立但同频**出块（每 12s 各产一个块），确保：
- 每条订单的 T_exec、T_settle 包含真实区块等待开销
- 跨链延迟测量有意义（deposit 等源链出块 → fill 等目标链出块 → verify 等源链出块）
- 实验可复现（固定间隔消除随机性）

### Flash Security Bridge 链下组件

| 组件 | 位置 | 语言 | 说明 |
|------|------|------|------|
| DualPath Network | `dualpath_network/` | Go | 合并节点：P2P Gossip 网络 + Solver 风险评估+Claim + Validator 选优+门限签名 + 事件索引 + 链上合约交互 |
| Governance | `governance/` | Go | MultiSig 治理管理：提案创建、投票、执行 |


### Controlled Experiment 链下组件

| 组件 | 位置 | 语言 | 说明 |
|------|------|------|------|
| AsyncSC Relay | `Controlled_experiment/relay/AsyncSC_relay.ts` | TypeScript | DAS 延迟聚合签名生成与 ACP 中转 |
| zkBridge Relay | `Controlled_experiment/relay/zkbridge_relay.ts` | TypeScript | 区块头中继网络 |
| zkcross Audit | `Controlled_experiment/relay/zkcross_audit.ts` | TypeScript | 跨链审计协议 Ψ |
| Across Relayer | `Controlled_experiment/relay/Across_relay.ts` | TypeScript | Intent-based 快速填充与结算 |

### 实验数据目录

| 目录 | 内容 |
|------|------|
| `Experiment/A_Lantency/` | 延迟实验 |
| `Experiment/B_gas/` | Gas 成本实验 |
| `Experiment/C_overhead/` | 系统开销实验 |
| `Experiment/D_safety/` | 安全性实验 |
| `Experiment/E_attack_aesistance/` | 攻击抵御实验 |
