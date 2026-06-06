## a design for flash security bridge
# 链下组件运行说明

本项目文件夹：214服务器
```
/home/super/lihuihao/Cross-chain_aggregation
```
本系统包含三个链下组件：**Solver（中间商服务）**、**验证者网络（Validator Network）** 和 **治理委员会 CLI（Governance CLI）**。以下分别说明各组件的运行原理和启动方式。

链上合约：
1. sourcechain/OrderBook.sol 
用户：维护跨链订单的完整状态机，锁定资产发起跨链订单
2. sourcechain/SolverRegistry.so
Solver：注册表合约，提供solver对链上资产的质押、罚没、解质押事件
3. sourcechain/ThresholdSignature.sol
验证者网络：门限签名验证器，验证验证者网络的签名有效性，并提供OrderBook有效性证明
4. sourcechain/SignatureManager.sol
治理委员会：维护验证者集合
5. targetchain/FillPool.sol 
目标链：Solver 存入流动池、垫付
## 快速启动

### 1 前置条件

- Go 1.21+（solver）、Go 1.25+（validator）、Go 1.24+（governance）
- Node.js + npm（用于 Hardhat 部署链上合约）
- 两条 Hardhat 本地链（源链端口 8545，目标链端口 8546）

### 2 部署链上合约

```bash
# 终端 1：启动源链 Hardhat 节点
cd sourcechain
npx hardhat node --port 8545

# 终端 2：启动目标链 Hardhat 节点
cd targetchain
npx hardhat node --port 8546

# 终端 3：部署源链合约
cd sourcechain
npx hardhat run scripts/deploy.ts --network localhost

# 部署目标链合约
cd targetchain
npx hardhat run scripts/deploy.ts --network localhost
```

### 3 启动链下组件

```bash
# 终端 4：启动 Solver（2 个 Solver 在一个进程中）
cd solver_service
go run . -config config.json -log debug

# 终端 5：启动验证者网络（3 个验证者在一个进程中）
cd validator_service
go run . -config config.json -log debug

# Governance CLI 不需要常驻运行，按需使用：
cd governance_cli
PRIVATE_KEY=0x... go run . status
```

### 4 验证系统运行

```bash
# 检查 Solver 健康状态
curl http://localhost:8081/api/v1/health
curl http://localhost:8082/api/v1/health

# 检查验证者健康状态
curl http://localhost:9001/v1/health
curl http://localhost:9002/v1/health
curl http://localhost:9003/v1/health
```
---

## 一、Solver（中间商服务）

### 1.1 运行原理

solver_service文件夹下

Solver 是跨链交易的执行者，在目标链预先持有流动性资产，为用户先行垫付，实现低时延的跨链到账体验。其完整工作流程如下：

```
源链 OrderLocked 事件 → 风险评估 → 目标链填单 → 等待验证者签名 → 源链提款
```

**1. 事件监听**
- 通过轮询源链 RPC，监听 `OrderBook.OrderLocked` 事件。
- 首次启动回溯 50 个区块的历史事件，之后每 2 秒轮询一次新区块。
- 解析事件中的 `orderId`、`user`、`amount`、`targetChainId`、`recipient` 等字段。
- 过滤：只接指定给当前 Solver 或无指定 Solver（`solverHint == address(0)`）的订单。

**2. 风险评估（`assessRisk`）**
在接单前执行 8 项检查：
| 检查项 | 说明 |
|--------|------|
| 确认数门槛 | 当前区块确认数必须 >= `highRiskConf`（默认至少 1 个确认） |
| 风险分档 | 按确认数分为 4 档：高风险 / 中风险 / 低风险 / 极低风险，每档对应不同的盈利乘数 |
| Solver 活跃检查 | 调用 `SolverRegistry.isActiveSolver()` 确认 Solver 在链上处于 active 状态 |
| 链支持检查 | 调用 `SolverRegistry.isChainSupported()` 确认 Solver 已声明支持该目标链 |
| 流动性检查 | 原生币查 EOA 余额，ERC20 查 FillPool 池内余额，必须 >= 订单金额 |
| 盈利检查 | `手续费 - Gas成本 >= minProfit × 风险乘数` |
| Gas 价格检查 | 当前 Gas 价格不超过 `maxGasGwei` 上限 |
| 金额上限 | 订单金额不超过 `maxAmountWei` 上限 |
| 超时检查 | 订单未超时 |

风险分档使用配置的分档阈值：
- `confirmations >= confirmations`（配置值）→ **极低风险**（盈利乘数 1.0x）
- `confirmations >= lowRiskConf` → **低风险**（盈利乘数可配，默认 1.5x）
- `confirmations >= mediumRiskConf` → **中风险**（默认 2.0x）
- `confirmations >= highRiskConf` → **高风险**（默认 3.0x）

**3. 目标链填单（`doFill`）**
- 状态机进入 `FILLING` 状态。
- 引入随机 jitter（0~3 秒），减少多 Solver 并发碰撞。
- 通过 FillPool 合约调用 `fillOrderETH`（原生币）或 `fillOrderERC20`（代币）。
- 支持指数退避重试（最多 5 次，延迟 2s/4s/8s/16s/32s）。
- 等待交易确认并解析 receipt 中的 `fillTxHash`。
- 防重：填单前和填单后均检查 `filledOrders[orderId]`，若已被其他 Solver 抢先则标记为 `REJECTED`。

**4. 接收验证者签名**
- Solver 启动 HTTP API 服务（`/api/v1/settlement-proof`），接收验证者网络推送的聚合签名。
- 收到签名后异步执行提款。

**5. 源链提款（`doSettle`）**
- 先本地调用 `ThresholdSigVerifier.verify()` 验签。
- 验证通过后在源链调用 `OrderBook.settleAndWithdraw()` 提交聚合签名并领取本金 + 手续费。
- 同样支持指数退避重试和 receipt 确认。

**6. 崩溃恢复**
- 启动时从 SQLite 数据库恢复 `FILLING`、`FILLED`、`SETTLING` 等中间态订单，重新加入处理队列。

**7. 订单状态机**

```
PENDING → (评估通过) → FILLING → FILLED → (收到签名) → SETTLING → SETTLED
PENDING → (评估失败) → REJECTED
任意状态 → (超时/异常) → FAILED
```

### 1.2 代码结构

```
solver_service/
├── main.go          # 程序入口，支持单/多 Solver 模式
├── solver.go        # 核心逻辑：事件监听、风险评估、填单、提款、HTTP API
├── contracts.go     # 链上合约绑定（OrderBook, FillPool, SolverRegistry, ThresholdSigVerifier）
├── store.go         # SQLite 存储层（订单、事件去重、区块追踪）
├── types.go         # 配置结构体、订单状态常量、事件结构体
├── utils.go         # 工具函数（日志初始化、Wei 转换、重试、地址转换）
├── config.json      # 多 Solver 配置文件示例（solver-alpha + solver-beta）
├── config1.json     # 单 Solver 配置文件示例
├── config2.json     # 另一个单 Solver 配置文件示例
├── abi/             # 合约 ABI 文件（OrderBook, FillPool, SolverRegistry, ThresholdSigVerifier）
├── data/            # SQLite 数据库文件目录
└── go.mod / go.sum  # Go 模块依赖
```

### 1.3 启动命令

**单 Solver 模式：**

```bash
cd solver_service
go run . -config config1.json
```

或使用已编译的二进制：

```bash
cd solver_service
go build -o solver_service .
./solver_service -config config1.json -log info
```

**多 Solver 模式（同一进程运行多个 Solver）：**

```bash
cd solver_service
go run . -config config.json
```

**命令行参数：**

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-config` | `config.json` | 配置文件路径 |
| `-log` | `info` | 日志级别：debug / info / warn / error |

### 1.4 配置文件说明

配置文件支持两种格式：

**格式一：单 Solver**（顶层直接包含 `solverId` 字段）

```json
{
    "solverId": "solver-alpha",
    "privateKey": "0x...",
    "dbPath": "./data/solver-alpha.db",
    "apiPort": 8081,
    "minProfitWei": "1000000000000000",
    "maxAmountWei": "10000000000000000000",
    "sourceChain": { ... },
    "targetChains": [ ... ],
    "contracts": { ... }
}
```

**格式二：多 Solver**（顶层包含 `solvers` 数组）

```json
{
    "solvers": [
        { "solverId": "solver-alpha", ... },
        { "solverId": "solver-beta", ... }
    ]
}
```

**关键配置参数：**

| 参数 | 说明 |
|------|------|
| `solverId` | Solver 唯一标识 |
| `privateKey` | Solver EOA 私钥（用于签名交易） |
| `apiPort` | HTTP API 端口（接收验证者推送的聚合签名），设为 0 禁用 |
| `minProfitWei` | 最低盈利阈值（wei 字符串），低于此值不接单 |
| `maxAmountWei` | 单笔最大金额上限（wei 字符串） |
| `sourceChain.chainId` | 源链 chain ID |
| `sourceChain.rpcUrl` | 源链 RPC 端点 |
| `sourceChain.confirmations` | 极低风险所需确认数 |
| `sourceChain.highRiskConf` | 高风险门槛（最低确认数） |
| `sourceChain.mediumRiskConf` | 中风险门槛 |
| `sourceChain.lowRiskConf` | 低风险门槛 |
| `sourceChain.highRiskMultiplier` | 高风险时 minProfit 乘数 |
| `sourceChain.mediumRiskMultiplier` | 中风险时 minProfit 乘数 |
| `sourceChain.lowRiskMultiplier` | 低风险时 minProfit 乘数 |
| `targetChains[].chainId` | 目标链 chain ID |
| `targetChains[].rpcUrl` | 目标链 RPC 端点 |
| `contracts.orderBook` | 源链 OrderBook 合约地址 |
| `contracts.solverRegistry` | 源链 SolverRegistry 合约地址 |
| `contracts.verifier` | 源链 ThresholdSigVerifier 合约地址 |
| `contracts.fillPools` | 目标链 FillPool 合约地址映射（chainId → address） |

---

## 二、验证者网络（Validator Network）

### 2.1 运行原理

validator_service文件夹下


验证者网络是系统的安全核心，负责观测源链锁定事件和目标链履约事件，验证二者的匹配关系，并通过门限签名（ECDSA M-of-N 多重签名）生成结算授权证明，作为 Solver 提款的依据。

```
            ┌─────────────────────────────────────────┐
            │           验证者网络 (P2P Gossip)         │
            │                                         │
源链 ───────► 监听 OrderLocked ──► 存入 locks 表       │
            │                         │               │
目标链 ─────► 监听 OrderFilled ──► 存入 fills 表       │
            │                         │               │
            │         匹配 (matchLoop)              │
            │         lock + fill 配对成功             │
            │              │                          │
            │         生成 ECDSA 签名                   │
            │         (EIP-191 personal_sign)         │
            │              │                          │
            │    ┌─────────┴─────────┐                │
            │    │  Gossip 给 Peers  │                │
            │    └─────────┬─────────┘                │
            │              │                          │
            │    聚合引擎 (pushLoop)                    │
            │    收集 >= threshold 个签名               │
            │    按签名者地址排序拼接                    │
            │              │                          │
            └──────────────┼──────────────────────────┘
                           │
                           ▼ 推送聚合签名 (HTTP POST)
                    Solver 的 /api/v1/settlement-proof
```

**1. 事件索引**
- **源链索引器**（`listenSourceEvents`）：每 2 秒轮询源链 RPC，通过 `eth_getLogs` 解析 `OrderBook.OrderLocked` 事件，存入本地 SQLite 的 `locks` 表。字段：`orderId`、`user`、`amount`、`sourceTxHash`、`sourceBlock`。
- **目标链索引器**（`listenTargetEvents`）：每 2 秒轮询每条目标链的 RPC，解析 `FillPool.OrderFilled` 事件，存入 `fills` 表。字段：`orderId`、`solver`、`token`、`amount`、`recipient`、`sourceChainId`、`fillTxHash`。
- 事件去重：通过 `processed_events` 表避免重复处理同一事件。
- 区块追踪：通过 `chain_state` 表记录每条链的最后处理区块号，重启后断点续扫。

**2. 匹配验证**（`matchAndSign`，每 3 秒轮询）
- 扫描内存中同时存在 `pendingLockIDs` 和 `pendingFillIDs` 的 `orderId`。
- 调用 `verifyMatch()` 验证 `lock.amount == fill.amount`。
- 验证通过后生成 ECDSA 签名。

**3. 签名生成**（`signSettlement`）
- 构建消息哈希：`keccak256(abi.encodePacked(orderId, solver, fillTxHash))`。
- 添加 EIP-191 前缀：`"\x19Ethereum Signed Message:\n32" + messageHash`。
- 使用验证者私钥对前缀后的哈希做 ECDSA 签名。
- 签名保存到本地 `signatures` 表。

**4. Gossip 广播**（`gossipSignature`）
- 签名完成后立即 HTTP POST 给配置中所有 `peers` 的 `/v1/signatures` 端点。
- 其他验证者节点通过 HTTP API 接收并存入本地 `signatures` 表。
- 这是一种简单的 Gossip 实现：每个节点只发给直接 peers，不进行多跳转发。

**5. 聚合推送**（`aggregateAndPush`，每 5 秒轮询）
- 扫描 `signatures` 表中签名数量 >= `threshold` 的 `orderId`。
- 聚合签名：按签名者地址字母序升序排列，将各 65 字节 ECDSA 签名拼接为一个 bytes。
- 通过 HTTP POST 推送给所有配置的 Solver 端点（`/api/v1/settlement-proof`）。
- 防重复推送：通过 `pushedProofs` 内存集合记录已推送的 orderId。

**6. HTTP API 端点**

| 端点 | 方法 | 说明 |
|------|------|------|
| `/v1/signatures` | POST | 接收其他验证者节点 Gossip 来的签名 |
| `/v1/signatures/{orderId}` | GET | 查询某订单的所有签名（供调试） |
| `/v1/health` | GET | 健康检查 |

### 2.2 代码结构

```
validator_service/
├── main.go          # 程序入口，支持单/多验证者模式
├── validator.go     # 核心逻辑：事件监听、匹配验证、签名、Gossip、聚合推送、HTTP API
├── contracts.go     # 合约 ABI 加载和事件解析
├── store.go         # SQLite 存储层（locks、fills、signatures、事件去重、区块追踪）
├── types.go         # 配置结构体、事件结构体、签名结构体
├── utils.go         # 工具函数
├── config.json      # 多验证者配置文件示例（3 个验证者，3-of-5 门限）
├── abi/             # 合约 ABI 文件
├── data/            # SQLite 数据库文件目录
└── go.mod / go.sum  # Go 模块依赖
```

### 2.3 启动命令

**多验证者模式（推荐，一个进程运行所有验证者节点）：**

```bash
cd validator_service
go run . -config config.json
```

**单验证者模式：**

创建一个单验证者配置文件（例如 `config-single.json`）：

```json
{
    "validatorId": "validator-0",
    "privateKey": "0x...",
    "dbPath": "./data/validator-0.db",
    "apiPort": 9001,
    "sourceChain": { ... },
    "targetChains": [ ... ],
    "peers": [ ... ],
    "threshold": 3,
    "solvers": [ ... ],
    "contracts": { ... }
}
```

```bash
cd validator_service
go run . -config config-single.json
```

**使用已编译的二进制：**

```bash
cd validator_service
go build -o validator_service .
./validator_service -config config.json -log info
```

**命令行参数：**

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-config` | `config.json` | 配置文件路径 |
| `-log` | `info` | 日志级别：debug / info / warn / error |

### 2.4 配置文件说明

**关键配置参数：**

| 参数 | 说明 |
|------|------|
| `validatorId` | 验证者唯一标识 |
| `privateKey` | 验证者 EOA 私钥（用于 ECDSA 签名） |
| `apiPort` | 本节点 HTTP API 端口 |
| `sourceChain.chainId` | 源链 chain ID |
| `sourceChain.rpcUrl` | 源链 RPC 端点 |
| `targetChains[].chainId` | 每条目标链的 chain ID |
| `targetChains[].rpcUrl` | 每条目标链的 RPC 端点 |
| `peers` | 其他验证者节点列表（address + url） |
| `threshold` | 门限签名最少签名数（M-of-N 中的 M） |
| `solvers` | 目标 Solver 列表（id + url），聚合签名推送到这些端点 |
| `confirmations` | 事件确认数要求 |
| `contracts.orderBook` | 源链 OrderBook 合约地址 |
| `contracts.fillPools` | 目标链 FillPool 合约地址映射 |
| `contracts.verifier` | 源链 ThresholdSigVerifier 合约地址 |

**多验证者部署拓扑示例（config.json 中的 3 个节点）：**

```
validator-0 (port 9001, key=0xac09...)
├── peers: validator-1(:9002), validator-2(:9003), validator-3(:9004), validator-4(:9005)
├── threshold: 3
└── solvers: solver-alpha(:8081), solver-beta(:8082)

validator-1 (port 9002, key=0x59c6...)
├── peers: validator-0(:9001), validator-2(:9003), validator-3(:9004), validator-4(:9005)
├── threshold: 3
└── solvers: solver-alpha(:8081), solver-beta(:8082)

validator-2 (port 9003, key=0x5de4...)
├── peers: validator-0(:9001), validator-1(:9002), validator-3(:9004), validator-4(:9005)
├── threshold: 3
└── solvers: solver-alpha(:8081), solver-beta(:8082)
```

> **注意**：当前 config.json 仅配置了 3 个 validator（0/1/2），但 peers 列表中包含了 5 个地址。这是因为门限为 3-of-5，要达成共识至少需要 3 个验证者在线。

### 2.5 改进

目前为签名拼接，需要增加BFT 共识，BLS 门限签名（一次签名达成共识）

---

## 三、治理委员会 CLI（Governance CLI）

### 3.1 运行原理

治理委员会通过一个 CLI 工具与链上的 `MultiSigGovernor` 合约交互，所有治理操作均遵循多签提案流程：

```
委员会成员 → 创建提案 (propose) → 成员逐个签名 (sign) → 达到门限 → 执行提案 (execute)
```

**治理职责：**

1. **验证者集合管理**
   - `addValidator(address)` — 向 ThresholdSigVerifier 添加新验证者
   - `removeValidator(address)` — 移除验证者
   - `updateVerifierThreshold(uint256)` — 调整门限签名阈值

2. **费用参数调整**
   - `updateFeeParams(uint256,uint256,uint256,uint256)` — 调整 OrderBook 的 alpha/beta/gamma/minFee

3. **罚没执行**
   - `slash(address,uint256,uint256)` — 对违规 Solver 执行罚没（solver、金额、原因编码）

4. **验证器升级**
   - `updateSettlementVerifier(address)` — 替换结算验证器合约（如从 ECDSA 多签升级为 BLS 或 ZK）

5. **委员会自身管理**
   - `add-owner` — 新增多签委员会成员
   - `remove-owner` — 移除成员
   - `set-threshold` — 修改多签门限

6. **治理权迁移**
   - `migrate` — 将各受管合约的 governance 地址从当前 EOA 批量移交到 MultiSigGovernor

### 3.2 代码结构

```
governance_cli/
├── main.go          # 单文件 CLI，包含所有命令和合约交互
├── abi/             # 合约 ABI 文件（OrderBook, SolverRegistry, FillPool, ThresholdSigVerifier, MultiSigGovernor）
├── go.mod / go.sum  # Go 模块依赖
└── .governance.json # 配置文件（RPC、多签地址、受管合约列表）
```

### 3.3 启动命令

Governance CLI 不是常驻服务，而是一系列命令。所有操作都需要 `PRIVATE_KEY` 环境变量。

**基本格式：**

```bash
cd governance_cli
PRIVATE_KEY=0x<委员会成员私钥> go run . <命令> [参数...]
```

或使用已编译的二进制：

```bash
cd governance_cli
go build -o governance_cli .
PRIVATE_KEY=0x... ./governance_cli <命令> [参数...]
```

### 3.4 完整命令列表

#### 查看状态

```bash
PRIVATE_KEY=0x... go run . status
```

输出示例：
```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  MultiSigGovernor
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Address:   0x...
  Owners:    5 (threshold 3/5)
    [✓] 0xf39Fd6e51...
    [✓] 0x70997970C5...
    [✓] 0x3C44CdDdB6...
    [✓] 0x90F79bf6EB...
    [✓] 0x15d34AAf54...
  Proposals: 0 total
  ──────────────────────────────────────────────
  Governed Contracts:
    [?] ThresholdSigVerifier: 0x9fE46736...
    [?] SolverRegistry: 0xe7f1725E...
    [?] OrderBook: 0x5FbDB231...
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

#### 创建提案

```bash
# 添加验证者
PRIVATE_KEY=0x... go run . propose ThresholdSigVerifier addValidator 0xNewValidatorAddress

# 移除验证者
PRIVATE_KEY=0x... go run . propose ThresholdSigVerifier removeValidator 0xOldValidatorAddress

# 修改门限签名阈值
PRIVATE_KEY=0x... go run . propose ThresholdSigVerifier updateVerifierThreshold 4

# 调整费用参数 (alpha, beta, gamma, minFee)
PRIVATE_KEY=0x... go run . propose OrderBook updateFeeParams 20 0 2000000000000000 1000000000000000

# 罚没 Solver (solver地址, 金额(wei), 原因编码)
PRIVATE_KEY=0x... go run . propose SolverRegistry slash 0xSolverAddress 500000000000000000 1

# 更新结算验证器
PRIVATE_KEY=0x... go run . propose OrderBook updateSettlementVerifier 0xNewVerifierAddress

# 转让治理权
DESCRIPTION="Transfer governance to new committee" PRIVATE_KEY=0x... go run . propose OrderBook transferGovernance 0xNewGovernance
```

#### 签署提案

```bash
PRIVATE_KEY=0x... go run . sign 0
```

#### 撤销签署

```bash
PRIVATE_KEY=0x... go run . revoke 0
```

#### 执行提案（达到门限后）

```bash
PRIVATE_KEY=0x... go run . execute 0
```

#### 列出提案

```bash
# 列出未执行的提案
PRIVATE_KEY=0x... go run . list

# 列出所有提案（含已执行）
PRIVATE_KEY=0x... go run . list --all
```

#### 查看提案详情

```bash
PRIVATE_KEY=0x... go run . show 0
```

#### 管理委员会成员

```bash
# 新增委员会成员（会创建一个提案，需其他成员签署）
PRIVATE_KEY=0x... go run . add-owner 0xNewOwnerAddress

# 移除委员会成员
PRIVATE_KEY=0x... go run . remove-owner 0xOldOwnerAddress

# 修改多签门限
PRIVATE_KEY=0x... go run . set-threshold 4
```

#### 治理权迁移

当系统从开发阶段（EOA 单签）迁移到生产阶段（MultiSig 多签）时使用：

```bash
PRIVATE_KEY=0x<当前Governance的私钥> go run . migrate
```

此命令会自动遍历 `.governance.json` 中所有受管合约，将其 `governance` 地址批量更新为 MultiSigGovernor 地址。

### 3.5 配置文件说明

Governance CLI 的配置文件位于 `governance_cli/.governance.json`：

```json
{
    "rpcUrl": "http://127.0.0.1:8545",
    "chainId": 31337,
    "multiSig": "0xMultiSigGovernorAddress",
    "contracts": {
        "OrderBook": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        "SolverRegistry": "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
        "ThresholdSigVerifier": "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0"
    }
}
```

也可以通过环境变量覆盖部分配置：

| 环境变量 | 说明 |
|----------|------|
| `PRIVATE_KEY` | **（必需）** 签名者私钥 |
| `RPC_URL` | 覆盖 RPC 端点 |
| `MULTISIG` | 覆盖 MultiSigGovernor 地址 |
| `DESCRIPTION` | 提案描述文本 |

---

## 四、组件间交互总览

![alt text](image.png)

---
