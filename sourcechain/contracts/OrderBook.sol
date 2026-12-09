// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./CertificateV2.sol";

/**
 * @title OrderBook
 * @notice 跨链订单簿 —— 无状态订单 + 委员会证书 + 双路径防御
 *
 * 2026-11-23（stateless revision）：订单条款不再上链。
 *
 *   orderId = keccak256(chainid, address(this), user, salt, token, amount,
 *                       fee, destinationChainId, recipient, deadline)
 *
 *  · 唯一性由**用户自带的 salt** 保证，`orderNonces` 已删除；
 *  · `_orders` 记录与 `_orderRefs` 只在 V1（非可问责）模式下写入，
 *    V2 订单在 Locked 期间**零存储**：资金进合约余额，条款只进 `OrderLocked` 事件；
 *  · 终态（已结算或已退款）用 `spentBitmap` 一个 bit 表示，两种出口互斥；
 *  · 结算/退款都必须携带完整条款 calldata，链上重算 orderId 并
 *    `require(deriveId(t) == orderId, ...)`，这就是"条款一致性证明"：
 *    任何 amount/recipient/chain/token/fee/deadline 篡改都会得到另一个 id。
 *
 * 状态机（V2）：Locked（隐式，零存储）── settleOrder ──▶ Settled（bit=1）
 *                                     └─ refundCertified ─▶ Refunded（bit=1）
 * V1 仍保留 6 状态机（Locked → Claimed → Verified → Settled / Cancelled / Refunded），
 * 用于论文的 502,512 gas 基线与消融对照；V2 模式下这些入口全部回滚。
 */
interface ISettlementVerifier {
    function verify(
        bytes32 orderId,
        address solver,
        bytes32 fillTx,
        uint256 amount,
        bytes32 recipient,
        uint256 destinationChainId,
        bytes calldata signature
    ) external view returns (bool valid);

    function verifyHighQuorum(
        bytes32 orderId,
        address solver,
        bytes32 fillTx,
        uint256 amount,
        bytes32 recipient,
        uint256 destinationChainId,
        bytes calldata signature
    ) external view returns (bool valid);

    function verifyAssignment(bytes32 orderId, address solver, uint256 sourceChainId, bytes calldata signature)
        external
        view
        returns (bool valid);
}

interface ISolverRegistry {
    function isActiveSolver(address solver) external view returns (bool);
    function getSolverCapacity(address solver, uint256 chainId) external view returns (uint256);
    function consumeCapacity(address solver, uint256 chainId, uint256 amount) external;
    function restoreCapacity(address solver, uint256 chainId, uint256 amount) external;
    function isChainSupported(address solver, uint256 chainId) external view returns (bool);
    function getSolverStake(address solver) external view returns (uint256);
    function getReputation(address solver) external view returns (uint256);
    function recordFillSuccess(address solver) external;
    function recordFillFailure(address solver) external;
    function penalizeNonFill(address solver, uint256 amount, uint256 fee) external;
    function maxOrderValue(address solver) external view returns (uint256);
}

interface IAccountableVerifier {
    /// @notice Opens the epoch liability lock for a new order. Writes no per-order record.
    function registerOrder(address token, uint256 chain) external returns (uint256 epoch);

    /// @notice Releases the liability lock of the epoch that produced the certificate.
    function closeOrder(uint256 epoch) external;

    /// @notice Verifies a SETTLEMENT certificate against caller-supplied terms.
    /// @dev Reverts when the certificate is invalid; returns the certificate's epoch.
    function verifySettlement(bytes32 orderId, CertificateV2.Terms calldata t, bytes calldata proof)
        external
        view
        returns (uint256 epoch);

    /// @notice Verifies a REFUND (no-fill) certificate against caller-supplied terms.
    function verifyRefund(bytes32 orderId, CertificateV2.Terms calldata t, bytes calldata proof)
        external
        view
        returns (uint256 epoch);
}

contract OrderBook {
    bool public immutable accountableMode;

    /// @dev V2：已进入终态（Settled 或 Refunded）的订单位图。
    /// 键取 uint256(orderId) >> 8，位取 & 0xff。作用与旧 `withdrawnOrders`
    /// 相同 —— 保证"结算/退款/取消"三者全局互斥，且只付一次。
    mapping(uint256 => uint256) private spentBitmap;

    // ========== 状态机（仅 V1 / 非可问责模式） ==========
    //
    //   None ──create──▶ Locked ──verifyOrder──▶ Verified ──settleAndWithdraw──▶ Settled
    //                      │  │
    //                      │  ├──assignSolver（门限指派，同时写 winnerConfirmed）
    //                      │  ├──verifyAndSettle（合并验签 + 结算）
    //                      │  ├──resolveFillMismatch（恶意 fill 清算 → 保险池）
    //                      │  └──forceSettle（Verified 后冷静期，资金进申领队列）
    //                      ├──refund（未指派 + 超时 + 宽限期）
    //                      ├──refundStale（已指派但赢家失约）
    //                      └──cancel（Locked 且未指派，冷却期后）
    enum Status {
        Locked,     // 0
        Claimed,    // 1
        Verified,   // 2
        Settled,    // 3
        Cancelled,  // 4
        Refunded    // 5
    }

    /// @dev 仅 V1 写入。字段排布与 2026-10-29 的 5 槽布局一致。
    struct Order {
        address solver;            // 20
        Status status;             // 1
        uint64 timeout;            // 8
        address user;              // 20
        uint64 destinationChainId; // 8
        address token;             // 20
        uint96 amount;             // 12
        uint96 fee;                // 12
        uint64 lockedAt;           // 8
        uint96 settledFee;         // 12
        bytes32 recipient;         // 32
    }

    // ========== 费用参数（治理可调） ==========
    // Fee = F_min(P_gas) + α·v + β·v·Δt + ρ(level)·v·γ
    bytes32 private _feeParamsA;
    bytes32 private _feeParamsB;
    bytes32 private _feeParamsC;

    function _pf(bytes32 slot, uint256 i) private pure returns (uint256) {
        return (uint256(slot) >> (i * 64)) & type(uint64).max;
    }

    function _ps(bytes32 slot, uint256 i, uint256 v) private pure returns (bytes32) {
        require(v <= type(uint64).max, "Param too large");
        uint256 mask = uint256(type(uint64).max) << (i * 64);
        return bytes32((uint256(slot) & ~mask) | (v << (i * 64)));
    }

    function alpha() public view returns (uint256) { return _pf(_feeParamsA, 0); }
    function beta() public view returns (uint256) { return _pf(_feeParamsA, 1); }
    function gamma() public view returns (uint256) { return _pf(_feeParamsA, 2); }
    function minFee() public view returns (uint256) { return _pf(_feeParamsC, 0); }
    function blockTimeSeconds() public view returns (uint256) { return _pf(_feeParamsB, 0); }
    function settlementSeconds() public view returns (uint256) { return _pf(_feeParamsB, 1); }
    function gasFloorMarginBps() public view returns (uint256) { return _pf(_feeParamsB, 2); }
    function gasFill() public view returns (uint256) { return _pf(_feeParamsC, 1); }
    function gasSettle() public view returns (uint256) { return _pf(_feeParamsC, 2); }

    mapping(uint8 => uint256) public riskPremiumPpm;
    mapping(uint8 => uint256) public riskConfirmations;
    mapping(uint256 => uint8) public chainRiskLevel;
    mapping(uint256 => uint256) public chainAvgSettlementTime;
    mapping(uint256 => uint256) public chainConfirmations;

    address public settlementVerifier;
    address public solverRegistry;
    address public governance;

    /// @dev 仅 V1 写入。
    mapping(bytes32 => Order) private _orders;

    // ========== 保险申领队列（仅 V1；forceSettle 后的托管资金） ==========
    struct InsuranceClaim {
        bytes32 orderId;
        address token;
        uint256 amount;
        uint256 depositedAt;
        uint256 expiresAt;
        bool claimed;
    }
    mapping(address => InsuranceClaim[]) private _solverClaims;
    uint256 public insurancePoolETH;
    mapping(address => uint256) public insurancePoolERC20;
    uint256 public claimWindow = 30 days;
    uint256 public forceSettleDelay = 7 days;
    uint256 public cancelCooldown = 30 seconds;
    uint256 public refundGrace = 10 minutes;
    uint256 public minOrderTimeout = 10 minutes;
    /// @dev 分层安全性：V1 结算门槛提升的阈值。V2 的每一个结算已经强制 q+1。0 = 禁用。
    uint256 public highValueAmount;

    // ========== 事件 ==========
    /// @notice V2 的订单条款**只**存在于这个事件里（indexed: orderId, user）。
    event OrderLocked(
        bytes32 indexed orderId,
        address indexed user,
        uint256 amount,
        address token,
        bytes32 recipient,
        uint256 destinationChainId,
        uint256 deadline,
        uint256 fee,
        uint256 salt,
        uint256 epoch
    );
    event OrderVerified(bytes32 indexed orderId, address solver);
    event OrderSettled(bytes32 indexed orderId, address solver, uint256 payout);
    event OrderForceSettled(bytes32 indexed orderId, address solver, uint256 payout, address caller);
    event InsuranceClaimCreated(address indexed solver, uint256 claimIndex, bytes32 orderId, uint256 amount, uint256 expiresAt);
    event InsuranceClaimed(address indexed solver, uint256 claimIndex, uint256 amount);
    event InsuranceClaimExpired(address indexed solver, uint256 claimIndex, uint256 amount);
    event OrderCancelled(bytes32 indexed orderId, address user);
    event OrderRefunded(bytes32 indexed orderId, address user, uint256 amount);
    event SolverAssigned(bytes32 indexed orderId, address indexed solver, string endpoint);
    event WinnerConfirmed(bytes32 indexed orderId, address indexed winner);
    event OrderResolvedToInsurance(bytes32 indexed orderId, address indexed solver, uint256 insuranceAmount);
    event FeeParamsUpdated(uint256 alpha, uint256 beta, uint256 gamma, uint256 minFee);
    event ChainRiskUpdated(uint256 indexed chainId, uint8 riskLevel, uint256 avgSettlementTime);

    modifier onlyGovernance() {
        require(msg.sender == governance, "Only governance");
        _;
    }

    constructor(
        address _settlementVerifier,
        address _solverRegistry,
        uint256 _alpha,
        uint256 _beta,
        uint256 _gamma,
        uint256 _minFee
    ) {
        require(_settlementVerifier != address(0), "Invalid verifier");
        require(_solverRegistry != address(0), "Invalid registry");
        settlementVerifier = _settlementVerifier;
        (bool versionOK, bytes memory versionData) =
            _settlementVerifier.staticcall(abi.encodeWithSignature("protocolVersion()"));
        accountableMode = versionOK && versionData.length == 32 && abi.decode(versionData, (uint256)) == 2;
        solverRegistry = _solverRegistry;
        _feeParamsA = _ps(_ps(_ps(_feeParamsA, 0, _alpha), 1, _beta), 2, _gamma);
        _feeParamsC = _ps(_feeParamsC, 0, _minFee);
        governance = msg.sender;

        riskPremiumPpm[1] = 10;
        riskPremiumPpm[2] = 100;
        riskPremiumPpm[3] = 1000;
        riskPremiumPpm[4] = 10000;
        riskConfirmations[1] = 64;
        riskConfirmations[2] = 32;
        riskConfirmations[3] = 5;
        riskConfirmations[4] = 1;
        _feeParamsB = _ps(_ps(_feeParamsB, 0, 12), 1, 36);
        _feeParamsC = _ps(_ps(_feeParamsC, 1, 55206), 2, 205649);
        _feeParamsB = _ps(_feeParamsB, 2, 10000);
    }

    // ========== 无需信任的订单标识与终态位图 ==========

    /// @notice Recomputes the order id from terms. Concatenation order is normative.
    function deriveId(CertificateV2.Terms calldata t) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                t.user,
                t.salt,
                t.token,
                t.amount,
                t.fee,
                t.chain,
                t.recipient,
                t.deadline
            )
        );
    }

    /// @notice A second payout for the same order can never pass this check.
    function isSpent(bytes32 orderId) public view returns (bool) {
        uint256 id = uint256(orderId);
        return (spentBitmap[id >> 8] >> uint8(id)) & 1 == 1;
    }

    function spentWord(uint256 key) external view returns (uint256) {
        return spentBitmap[key];
    }

    function _markSpent(bytes32 orderId) private {
        uint256 id = uint256(orderId);
        spentBitmap[id >> 8] |= uint256(1) << uint8(id);
    }

    // ========== 阶段 1：创建并锁定订单 ==========

    /**
     * @notice 创建跨链订单（原生币），立即锁定
     * @param destinationChainId 目标链 ID
     * @param recipient          目标链接收者 (bytes32)
     * @param timeout            逾期时间戳
     * @param salt               用户自带唯一性盐（重复的 salt ⇒ 重复的 orderId）
     */
    function createOrderETH(uint256 destinationChainId, bytes32 recipient, uint256 timeout, uint256 salt)
        external
        payable
        returns (bytes32 orderId)
    {
        require(msg.value > 0, "Zero amount");
        require(msg.value < 2 ** 96, "Amount too large");
        require(destinationChainId < 2 ** 64, "Chain ID too large");
        require(destinationChainId != block.chainid, "Same chain");
        require(timeout > block.timestamp, "Timeout in past");
        require(timeout < 2 ** 64, "Timeout too large");
        require(timeout >= block.timestamp + minOrderTimeout, "Timeout below minimum");

        uint256 fee = _calculateFee(msg.value, destinationChainId, tx.gasprice);
        uint256 netAmount = msg.value - fee;
        orderId = _deriveRaw(msg.sender, salt, address(0), netAmount, fee, destinationChainId, recipient, timeout);
        require(!isSpent(orderId), "Order id already final");

        uint256 epoch;
        if (accountableMode) {
            epoch = IAccountableVerifier(settlementVerifier).registerOrder(address(0), destinationChainId);
        } else {
            _storeLegacy(orderId, msg.sender, address(0), netAmount, fee, destinationChainId, recipient, timeout);
        }

        emit OrderLocked(orderId, msg.sender, netAmount, address(0), recipient, destinationChainId, timeout, fee, salt, epoch);
    }

    /**
     * @notice 创建跨链订单（ERC20），立即拉取代币并锁定
     * @dev 调用前需 approve 本合约 netAmount + fee 额度的代币
     */
    function createOrderERC20(
        address token,
        uint256 netAmount,
        uint256 destinationChainId,
        bytes32 recipient,
        uint256 timeout,
        uint256 salt
    ) external returns (bytes32 orderId) {
        require(token != address(0), "Use createOrderETH for native");
        require(netAmount > 0, "Zero amount");
        require(netAmount < 2 ** 96, "Amount too large");
        require(destinationChainId < 2 ** 64, "Chain ID too large");
        require(destinationChainId != block.chainid, "Same chain");
        require(timeout > block.timestamp, "Timeout in past");
        require(timeout < 2 ** 64, "Timeout too large");
        require(timeout >= block.timestamp + minOrderTimeout, "Timeout below minimum");

        uint256 fee = _calculateFee(netAmount, destinationChainId, tx.gasprice);
        uint256 total = netAmount + fee;
        require(total < 2 ** 96, "Amount too large");

        orderId = _deriveRaw(msg.sender, salt, token, netAmount, fee, destinationChainId, recipient, timeout);
        require(!isSpent(orderId), "Order id already final");

        uint256 epoch;
        if (accountableMode) {
            epoch = IAccountableVerifier(settlementVerifier).registerOrder(token, destinationChainId);
        } else {
            _storeLegacy(orderId, msg.sender, token, netAmount, fee, destinationChainId, recipient, timeout);
        }

        emit OrderLocked(orderId, msg.sender, netAmount, token, recipient, destinationChainId, timeout, fee, salt, epoch);

        _safeTransferFrom(token, msg.sender, address(this), total);
    }

    function _deriveRaw(
        address user,
        uint256 salt,
        address token,
        uint256 amount,
        uint256 fee,
        uint256 chain,
        bytes32 recipient,
        uint256 deadline
    ) private view returns (bytes32) {
        return keccak256(
            abi.encode(block.chainid, address(this), user, salt, token, amount, fee, chain, recipient, deadline)
        );
    }

    /// @dev V1 only: the legacy state machine needs a stored record. This is the
    /// storage write the V2 stateless model removes (5 cold slots per order).
    function _storeLegacy(
        bytes32 orderId,
        address user,
        address token,
        uint256 amount,
        uint256 fee,
        uint256 chain,
        bytes32 recipient,
        uint256 deadline
    ) private {
        _orders[orderId] = Order({
            solver: address(0),
            status: Status.Locked,
            timeout: uint64(deadline),
            user: user,
            destinationChainId: uint64(chain),
            token: token,
            amount: uint96(amount),
            fee: uint96(fee),
            lockedAt: uint64(block.timestamp),
            settledFee: 0,
            recipient: recipient
        });
    }

    // ========== 阶段 2（V2）：证书结算 ==========

    /**
     * @notice 用委员会结算证书放款。**任意地址**可提交：收款人来自条款，提交者无自由裁量权。
     * @dev 三道检查，缺一不可：
     *      1. `deriveId(t) == orderId` —— 条款就是订单本身（篡改任一字段即得到另一个 id）；
     *      2. `!isSpent(orderId)` —— 结算/退款互斥，只付一次；
     *      3. 证书 —— M-of-N 委员会对 (条款承诺, 收款人, fill 锚点) 的签名。
     *      V2 没有链上选主，因此结算**强制**使用提升门限（q+1），见 AccountableVerifier。
     */
    function settleOrder(bytes32 orderId, CertificateV2.Terms calldata t, bytes calldata proof) external {
        require(accountableMode, "V1 order book");
        require(deriveId(t) == orderId, "Terms do not match orderId");
        require(t.beneficiary != address(0), "Zero beneficiary");
        require(!isSpent(orderId), "Order already final");

        uint256 epoch = IAccountableVerifier(settlementVerifier).verifySettlement(orderId, t, proof);

        _markSpent(orderId);
        IAccountableVerifier(settlementVerifier).closeOrder(epoch);

        // No reputation write here: on this path the only state the protocol needs
        // is "paid once". Reputation is an index over OrderSettled, and keeping the
        // transaction free of auxiliary writes is what makes 165k-scale settlement
        // possible. (The V1 path still credits it on chain.)
        uint256 payout = t.amount + t.fee;
        emit OrderSettled(orderId, t.beneficiary, payout);
        _transferOut(t.token, t.beneficiary, payout);
    }

    /**
     * @notice 用委员会无履约证书退款。资金只能回到条款里的 user。
     * @dev 与 settleOrder 共用 `spentBitmap` ⇒ 二者互斥（审计 D1/D2 的互斥要求）。
     */
    function refundCertified(bytes32 orderId, CertificateV2.Terms calldata t, bytes calldata proof) external {
        require(accountableMode, "V1 order book");
        require(deriveId(t) == orderId, "Terms do not match orderId");
        require(msg.sender == t.user, "Not owner");
        require(block.timestamp > t.deadline, "Not expired");
        require(!isSpent(orderId), "Order already final");

        uint256 epoch = IAccountableVerifier(settlementVerifier).verifyRefund(orderId, t, proof);

        _markSpent(orderId);
        IAccountableVerifier(settlementVerifier).closeOrder(epoch);

        uint256 amount = t.amount + t.fee;
        emit OrderRefunded(orderId, t.user, amount);
        _transferOut(t.token, t.user, amount);
    }

    // ========== V1（非可问责）订单生命周期 ==========

    function _legacyOrder(bytes32 orderId) private view returns (Order storage) {
        require(!accountableMode, "V2 uses stateless orders");
        return _orders[orderId];
    }

    /// @notice V1：验证者网络是否已确认赢家（由 solver != 0 推导）。
    function winnerConfirmed(bytes32 orderId) public view returns (bool) {
        return _orders[orderId].solver != address(0);
    }

    /// @notice V1：订单是否已进入终态。
    function withdrawnOrders(bytes32 orderId) public view returns (bool) {
        return _orders[orderId].status >= Status.Settled;
    }

    /// @notice V1：是否观测到 fill（certifiedFiller 非零）。V2 用 fill 的 write-once
    /// 唯一性 + `spentBitmap` 表达同一语义，不再有独立标志。
    mapping(bytes32 => address) public certifiedFiller;

    function fillObserved(bytes32 orderId) public view returns (bool) {
        return certifiedFiller[orderId] != address(0);
    }

    function cancel(bytes32 orderId) external {
        Order storage order = _legacyOrder(orderId);
        require(order.user == msg.sender, "Not owner");
        require(order.status == Status.Locked, "Not locked");
        require(order.solver == address(0), "Solver already assigned, use refund");
        require(block.timestamp >= order.lockedAt + cancelCooldown, "Cancel cooldown active");

        order.status = Status.Cancelled;
        uint256 refundAmount = uint256(order.amount) + uint256(order.fee);
        emit OrderCancelled(orderId, msg.sender);
        _transferOut(order.token, msg.sender, refundAmount);
    }

    function refund(bytes32 orderId) external {
        Order storage order = _legacyOrder(orderId);
        require(order.user == msg.sender, "Not owner");
        require(order.status == Status.Locked, "Not locked");
        require(block.timestamp > order.timeout + refundGrace, "Refund grace not elapsed");
        require(!winnerConfirmed(orderId), "Winner confirmed - refund blocked");
        require(!fillObserved(orderId), "Fill observed - refund blocked");

        order.status = Status.Refunded;
        uint256 refundAmount = uint256(order.amount) + uint256(order.fee);
        emit OrderRefunded(orderId, msg.sender, refundAmount);
        _transferOut(order.token, msg.sender, refundAmount);
    }

    function refundStale(bytes32 orderId) external {
        Order storage order = _legacyOrder(orderId);
        require(order.user == msg.sender, "Not owner");
        require(order.status == Status.Claimed, "Not claimed");
        require(order.solver != address(0), "No solver assigned, use refund");
        require(winnerConfirmed(orderId), "Winner not confirmed");
        require(block.timestamp > order.timeout + refundGrace, "Refund grace not elapsed");
        require(!fillObserved(orderId), "Fill observed - refund blocked");
        require(!withdrawnOrders(orderId), "Already withdrawn");

        order.status = Status.Refunded;
        ISolverRegistry(solverRegistry).restoreCapacity(order.solver, order.destinationChainId, order.amount);
        ISolverRegistry(solverRegistry).recordFillFailure(order.solver);
        ISolverRegistry(solverRegistry).penalizeNonFill(order.solver, order.amount, order.fee);

        uint256 refundAmount = uint256(order.amount) + uint256(order.fee);
        emit OrderRefunded(orderId, msg.sender, refundAmount);
        _transferOut(order.token, msg.sender, refundAmount);
    }

    function assignSolver(bytes32 orderId, address solver, string calldata endpoint, bytes calldata signatures) external {
        Order storage order = _legacyOrder(orderId);
        require(order.status == Status.Locked, "Not locked");
        require(order.solver == address(0), "Already assigned");
        require(
            order.amount <= ISolverRegistry(solverRegistry).maxOrderValue(solver),
            "Collateral coverage"
        );
        require(
            ISettlementVerifier(settlementVerifier).verifyAssignment(orderId, solver, block.chainid, signatures),
            "Invalid assignment proof"
        );

        order.solver = solver;
        order.status = Status.Claimed;
        ISolverRegistry(solverRegistry).consumeCapacity(solver, order.destinationChainId, order.amount);

        emit SolverAssigned(orderId, solver, endpoint);
        emit WinnerConfirmed(orderId, solver);
    }

    function verifyOrder(bytes32 orderId, address actualFiller, bytes32 fillTxHash, bytes calldata signature) external {
        Order storage order = _legacyOrder(orderId);
        require(order.status == Status.Locked || order.status == Status.Claimed, "Not locked/claimed");
        require(order.solver != address(0), "Not claimed");
        require(actualFiller != address(0), "Zero filler");

        require(
            ISettlementVerifier(settlementVerifier).verify(
                orderId, actualFiller, fillTxHash, order.amount, order.recipient, order.destinationChainId, signature
            ),
            "Invalid settlement proof"
        );
        if (highValueAmount > 0 && order.amount >= highValueAmount) {
            require(
                ISettlementVerifier(settlementVerifier).verifyHighQuorum(
                    orderId, actualFiller, fillTxHash, order.amount, order.recipient, order.destinationChainId, signature
                ),
                "High-value order requires higher quorum"
            );
        }

        certifiedFiller[orderId] = actualFiller;
        if (order.solver == actualFiller) {
            order.status = Status.Verified;
            emit OrderVerified(orderId, actualFiller);
        }
    }

    function confirmWinner(bytes32 orderId, address winner, bytes calldata signatures) external {
        Order storage order = _legacyOrder(orderId);
        require(order.status == Status.Locked || order.status == Status.Claimed, "Not locked/claimed");
        require(order.solver == winner, "Winner mismatch");
        require(
            ISettlementVerifier(settlementVerifier).verifyAssignment(orderId, winner, block.chainid, signatures),
            "Invalid winner confirmation proof"
        );
        emit WinnerConfirmed(orderId, winner);
    }

    function resolveFillMismatch(bytes32 orderId, address actualFiller) external {
        Order storage order = _legacyOrder(orderId);
        require(order.status == Status.Claimed, "Not claimed");
        require(fillObserved(orderId), "No fill observed");
        require(!withdrawnOrders(orderId), "Already withdrawn");
        require(order.solver != address(0), "Not assigned");
        require(actualFiller != order.solver, "Not a mismatch");
        require(actualFiller == certifiedFiller[orderId], "Filler not certified");

        order.status = Status.Settled;
        ISolverRegistry(solverRegistry).recordFillFailure(actualFiller);
        ISolverRegistry(solverRegistry).restoreCapacity(order.solver, order.destinationChainId, order.amount);

        uint256 insuranceAmount = uint256(order.amount) + uint256(order.fee);
        if (order.token == address(0)) {
            insurancePoolETH += insuranceAmount;
        } else {
            insurancePoolERC20[order.token] += insuranceAmount;
        }

        uint256 compensation = _settledFee(order);
        if (compensation > 0) {
            uint256 claimIndex = _solverClaims[order.solver].length;
            _solverClaims[order.solver].push(
                InsuranceClaim({
                    orderId: orderId,
                    token: order.token,
                    amount: compensation,
                    depositedAt: block.timestamp,
                    expiresAt: block.timestamp + claimWindow,
                    claimed: false
                })
            );
            emit InsuranceClaimCreated(order.solver, claimIndex, orderId, compensation, block.timestamp + claimWindow);
        }

        emit OrderResolvedToInsurance(orderId, order.solver, insuranceAmount);
    }

    function settleAndWithdraw(bytes32 orderId) external {
        Order storage order = _legacyOrder(orderId);
        require(order.status == Status.Verified, "Not verified");
        require(msg.sender == order.solver, "Not solver");

        order.status = Status.Settled;
        ISolverRegistry(solverRegistry).restoreCapacity(msg.sender, order.destinationChainId, order.amount);
        ISolverRegistry(solverRegistry).recordFillSuccess(msg.sender);

        uint256 payout = uint256(order.amount) + _settledFee(order);
        emit OrderSettled(orderId, msg.sender, payout);
        _transferOut(order.token, msg.sender, payout);
    }

    function verifyAndSettle(bytes32 orderId, address actualFiller, bytes32 fillTxHash, bytes calldata signature)
        external
    {
        Order storage order = _legacyOrder(orderId);
        require(order.status == Status.Locked || order.status == Status.Claimed, "Not locked/claimed");
        require(actualFiller != address(0), "Zero filler");

        require(
            ISettlementVerifier(settlementVerifier).verify(
                orderId, actualFiller, fillTxHash, order.amount, order.recipient, order.destinationChainId, signature
            ),
            "Invalid settlement proof"
        );
        bool highChecked;
        if (highValueAmount > 0 && order.amount >= highValueAmount) {
            require(
                ISettlementVerifier(settlementVerifier).verifyHighQuorum(
                    orderId, actualFiller, fillTxHash, order.amount, order.recipient, order.destinationChainId, signature
                ),
                "High-value order requires higher quorum"
            );
            highChecked = true;
        }

        certifiedFiller[orderId] = actualFiller;

        bool wasAssigned = order.solver != address(0);
        if (!wasAssigned) {
            if (!highChecked) {
                require(
                    ISettlementVerifier(settlementVerifier).verifyHighQuorum(
                        orderId, actualFiller, fillTxHash, order.amount, order.recipient, order.destinationChainId,
                        signature
                    ),
                    "Unassigned order requires higher quorum"
                );
            }
            order.solver = actualFiller;
        } else if (order.solver != actualFiller) {
            return;
        }

        order.status = Status.Verified;
        emit OrderVerified(orderId, actualFiller);

        order.status = Status.Settled;
        if (wasAssigned) {
            ISolverRegistry(solverRegistry).restoreCapacity(actualFiller, order.destinationChainId, order.amount);
        }
        ISolverRegistry(solverRegistry).recordFillSuccess(actualFiller);

        uint256 payout = uint256(order.amount) + _settledFee(order);
        emit OrderSettled(orderId, actualFiller, payout);
        _transferOut(order.token, actualFiller, payout);
    }

    function forceSettle(bytes32 orderId) external {
        Order storage order = _legacyOrder(orderId);
        require(order.status == Status.Verified, "Not verified");
        require(block.timestamp >= order.lockedAt + forceSettleDelay, "Too early to force settle");

        order.status = Status.Settled;
        ISolverRegistry(solverRegistry).restoreCapacity(order.solver, order.destinationChainId, order.amount);

        uint256 payout = uint256(order.amount) + _settledFee(order);
        uint256 claimIndex = _solverClaims[order.solver].length;
        _solverClaims[order.solver].push(
            InsuranceClaim({
                orderId: orderId,
                token: order.token,
                amount: payout,
                depositedAt: block.timestamp,
                expiresAt: block.timestamp + claimWindow,
                claimed: false
            })
        );

        emit OrderForceSettled(orderId, order.solver, payout, msg.sender);
        emit InsuranceClaimCreated(order.solver, claimIndex, orderId, payout, block.timestamp + claimWindow);
    }

    function claimForceSettledFunds(uint256 claimIndex) external {
        InsuranceClaim[] storage claims = _solverClaims[msg.sender];
        require(claimIndex < claims.length, "Invalid index");

        InsuranceClaim storage c = claims[claimIndex];
        require(!c.claimed, "Already claimed");
        require(block.timestamp < c.expiresAt, "Claim expired, funds moved to insurance pool");

        c.claimed = true;
        emit InsuranceClaimed(msg.sender, claimIndex, c.amount);
        _transferOut(c.token, msg.sender, c.amount);
    }

    function sweepExpiredClaims(address solver, uint256[] calldata indices) external onlyGovernance {
        InsuranceClaim[] storage claims = _solverClaims[solver];
        for (uint256 i = 0; i < indices.length; i++) {
            uint256 idx = indices[i];
            require(idx < claims.length, "Invalid index");
            InsuranceClaim storage c = claims[idx];
            require(!c.claimed, "Already claimed");
            require(block.timestamp >= c.expiresAt, "Not yet expired");

            c.claimed = true;
            if (c.token == address(0)) {
                insurancePoolETH += c.amount;
            } else {
                insurancePoolERC20[c.token] += c.amount;
            }
            emit InsuranceClaimExpired(solver, idx, c.amount);
        }
    }

    function compensateFromInsurance(address payable beneficiary, address token, uint256 amount)
        external
        onlyGovernance
    {
        if (token == address(0)) {
            require(insurancePoolETH >= amount, "Insufficient ETH insurance pool");
            insurancePoolETH -= amount;
        } else {
            require(insurancePoolERC20[token] >= amount, "Insufficient token insurance pool");
            insurancePoolERC20[token] -= amount;
        }
        _transferOut(token, beneficiary, amount);
    }

    function donateToInsurancePool() external payable {
        insurancePoolETH += msg.value;
    }

    // ========== 治理 ==========

    function setHighValueAmount(uint256 amount) external onlyGovernance {
        highValueAmount = amount;
    }

    function setInsuranceParams(uint256 _forceSettleDelay, uint256 _claimWindow) external onlyGovernance {
        require(_forceSettleDelay > 0 && _claimWindow > 0, "Zero not allowed");
        forceSettleDelay = _forceSettleDelay;
        claimWindow = _claimWindow;
    }

    uint256 public constant MIN_CANCEL_COOLDOWN = 12 seconds;

    function setCancelCooldown(uint256 _cancelCooldown) external onlyGovernance {
        require(_cancelCooldown >= MIN_CANCEL_COOLDOWN, "Cooldown below safe minimum");
        cancelCooldown = _cancelCooldown;
    }

    function setRefundPolicy(uint256 _refundGrace, uint256 _minOrderTimeout) external onlyGovernance {
        require(_minOrderTimeout > 0, "Zero timeout");
        refundGrace = _refundGrace;
        minOrderTimeout = _minOrderTimeout;
    }

    function updateFeeParams(uint256 _alpha, uint256 _beta, uint256 _gamma, uint256 _minFee)
        external
        onlyGovernance
    {
        _feeParamsA = _ps(_ps(_ps(_feeParamsA, 0, _alpha), 1, _beta), 2, _gamma);
        _feeParamsC = _ps(_feeParamsC, 0, _minFee);
        emit FeeParamsUpdated(_alpha, _beta, _gamma, _minFee);
    }

    function setRiskPremium(uint8 level, uint256 ppm) external onlyGovernance {
        require(level >= 1 && level <= 4, "Risk level must be 1-4");
        riskPremiumPpm[level] = ppm;
    }

    function setGasFloorParams(
        uint256 _gasFill,
        uint256 _gasSettle,
        uint256 _gasFloorMarginBps,
        uint256 _blockTimeSeconds,
        uint256 _settlementSeconds
    ) external onlyGovernance {
        require(_gasFloorMarginBps <= 100000, "Margin too large");
        require(_blockTimeSeconds > 0, "Block time must be > 0");
        _feeParamsC = _ps(_ps(_feeParamsC, 1, _gasFill), 2, _gasSettle);
        _feeParamsB =
            _ps(_ps(_ps(_feeParamsB, 2, _gasFloorMarginBps), 0, _blockTimeSeconds), 1, _settlementSeconds);
    }

    function setChainConfirmations(uint256 chainId, uint256 confs) external onlyGovernance {
        chainConfirmations[chainId] = confs;
    }

    function setChainRiskParams(uint256 chainId, uint8 riskLevel, uint256 avgSettlementTime)
        external
        onlyGovernance
    {
        require(riskLevel >= 1 && riskLevel <= 4, "Risk level must be 1-4");
        require(avgSettlementTime > 0, "Settlement time must be > 0");
        chainRiskLevel[chainId] = riskLevel;
        chainAvgSettlementTime[chainId] = avgSettlementTime;
        emit ChainRiskUpdated(chainId, riskLevel, avgSettlementTime);
    }

    function setChainRiskParamsBatch(
        uint256[] calldata chainIds,
        uint8[] calldata riskLevels,
        uint256[] calldata avgSettlementTimes
    ) external onlyGovernance {
        require(chainIds.length == riskLevels.length, "Length mismatch: riskLevels");
        require(chainIds.length == avgSettlementTimes.length, "Length mismatch: avgTimes");
        for (uint256 i = 0; i < chainIds.length; i++) {
            require(riskLevels[i] >= 1 && riskLevels[i] <= 4, "Risk level must be 1-4");
            require(avgSettlementTimes[i] > 0, "Settlement time must be > 0");
            chainRiskLevel[chainIds[i]] = riskLevels[i];
            chainAvgSettlementTime[chainIds[i]] = avgSettlementTimes[i];
            emit ChainRiskUpdated(chainIds[i], riskLevels[i], avgSettlementTimes[i]);
        }
    }

    function updateSettlementVerifier(address _verifier) external onlyGovernance {
        require(!accountableMode, "V2 verifier pinned for existing liabilities");
        require(_verifier != address(0), "Zero address");
        settlementVerifier = _verifier;
    }

    function transferGovernance(address newGov) external onlyGovernance {
        require(newGov != address(0), "Zero address");
        governance = newGov;
    }

    // ========== 查询 ==========

    /// @notice V1 订单记录。V2 订单没有链上记录：条款在 `OrderLocked` 事件里。
    function getOrder(bytes32 orderId) external view returns (Order memory) {
        return _orders[orderId];
    }

    function getChainRiskParams(uint256 chainId)
        external
        view
        returns (uint8 riskLevel, uint256 avgSettlementTime)
    {
        uint8 rl = chainRiskLevel[chainId];
        if (rl == 0) rl = 2;
        uint256 st = chainAvgSettlementTime[chainId];
        if (st == 0) st = 300;
        return (rl, st);
    }

    function getSolverClaimCount(address solver) external view returns (uint256) {
        return _solverClaims[solver].length;
    }

    function getSolverClaim(address solver, uint256 index)
        external
        view
        returns (
            bytes32 orderId,
            address token,
            uint256 amount,
            uint256 depositedAt,
            uint256 expiresAt,
            bool claimed
        )
    {
        InsuranceClaim storage c = _solverClaims[solver][index];
        return (c.orderId, c.token, c.amount, c.depositedAt, c.expiresAt, c.claimed);
    }

    // ========== 费用计算 ==========

    function _settledFee(Order storage order) private view returns (uint256) {
        return order.settledFee == 0 ? uint256(order.fee) : uint256(order.settledFee);
    }

    function _calculateFee(uint256 amount, uint256 destinationChainId, uint256 gasPrice)
        internal
        view
        returns (uint256)
    {
        uint8 riskLevel = chainRiskLevel[destinationChainId];
        if (riskLevel == 0) riskLevel = 2;
        if (riskLevel > 4) riskLevel = 4;

        uint256 confs = chainConfirmations[destinationChainId];
        if (confs == 0) confs = riskConfirmations[riskLevel];
        uint256 settle = chainAvgSettlementTime[destinationChainId];

        bytes32 pA = _feeParamsA;
        bytes32 pB = _feeParamsB;
        bytes32 pC = _feeParamsC;
        uint256 _blockTime = _pf(pB, 0);
        uint256 _gasFill = _pf(pC, 1);
        uint256 _gasSettle = _pf(pC, 2);
        uint256 _marginBps = _pf(pB, 2);
        uint256 _minFee = _pf(pC, 0);

        if (settle == 0) settle = _pf(pB, 1);
        uint256 dt = confs * _blockTime + settle;

        uint256 svc = (amount * _pf(pA, 0)) / 10000;
        uint256 timeFee = (amount * _pf(pA, 1) * dt) / (1000000 * 3600);
        uint256 riskFee = ((amount * riskPremiumPpm[riskLevel]) / 1000000) * _pf(pA, 2) / 10000;

        uint256 total = svc + timeFee + riskFee;
        uint256 gasFloor = ((_gasFill + _gasSettle) * gasPrice * (10000 + _marginBps)) / 10000;
        uint256 floor = gasFloor > _minFee ? gasFloor : _minFee;
        return floor + total;
    }

    function calculateFee(uint256 amount, uint256 destinationChainId) external view returns (uint256) {
        return _calculateFee(amount, destinationChainId, tx.gasprice);
    }

    function calculateFeeWithGasPrice(uint256 amount, uint256 destinationChainId, uint256 gasPrice)
        external
        view
        returns (uint256)
    {
        return _calculateFee(amount, destinationChainId, gasPrice);
    }

    // ========== 内部辅助 ==========

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool success, bytes memory data) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        require(success && (data.length == 0 || abi.decode(data, (bool))), "ERC20 transferFrom failed");
    }

    function _transferOut(address token, address to, uint256 amount) internal {
        if (amount == 0) return;
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            require(ok, "ETH transfer failed");
        } else {
            (bool success, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
            require(success && (data.length == 0 || abi.decode(data, (bool))), "ERC20 transfer failed");
        }
    }
}
