// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title SolverRegistry
 * @notice Solver 注册表 —— 管理 Solver 质押、服务容量、多链交易域
 *
 * 核心职责：
 *  1. Solver 注册与注销
 *  2. 按链维护服务容量（可服务额度）
 *  3. 质押 / 解质押
 *  4. 罚没接口（仅治理委员会可调用）
 *  5. 服务域管理（每个 Solver 支持哪些链）
 */

interface IInsurancePool {
    function donateToInsurancePool() external payable;
}

interface IReputationVerifier {
    function verifyMessage(bytes32 msgHash, bytes calldata signature) external view returns (bool);
}

contract SolverRegistry {
    // ========== Solver 信息 ==========
    struct SolverInfo {
        address solver;
        uint256 stake;                  // 质押金额（原生币）
        bool active;
        uint256 registeredAt;
        // chainId => isSupported
        mapping(uint256 => bool) supportedChains;
        // chainId => remaining capacity
        mapping(uint256 => uint256) capacity;
        // 信誉评分 (0-10000, 初始 5000)
        uint256 reputation;
        uint256 successfulFills;        // 成功 fill 次数
        uint256 failedFills;            // 超时未 fill 次数
        uint256 consensusSigned;        // 参与的共识轮数
        // 2026-10-24: 链上登记的费率折让（bps）。原实现只在 claim 里携带 discount，
        // 而 claim 的 P2P 广播会丢包 → 各验证者看到的 discount 不同 → 选主分裂。
        // 上链后全体验证者读到同一份数据，选主既确定又能保留竞价。
        uint256 discountBps;
    }

    // 全局配置
    uint256 public minStake;            // 最低质押
    uint256 public unstakeDelay;        // 解质押等待期（秒）
    uint256 public maxChainsPerSolver;  // 每个 Solver 最多支持的链数

    address public governance;
    address public orderBook;           // 有权扣减容量的合约
    address public insurancePool;       // 保险池地址 (罚没资金部分归入)
    address public reputationVerifier;  // 信誉更新的门限签名验证器

    mapping(uint256 => bool) public usedNonces; // 防重放

    mapping(address => SolverInfo) private _solvers;
    address[] private _solverList;

    /// @notice Solver → HTTP endpoint (验证者网络用)
    mapping(address => string) public solverEndpoints;

    // 解质押队列
    struct UnstakeRequest {
        uint256 amount;
        uint256 unlockAt;
    }
    mapping(address => UnstakeRequest) public unstakeRequests;

    // ========== 验证者白名单（治理维护） ==========
    //
    // 为什么需要它：结算证书只认"阈值个签名"，原先的验证者身份判据是
    // `isActiveSolver`，而 `register()` 是**无许可**的（交够 minStake 即可）。
    // 于是任何人都能注册 M 个新地址，自签一份 (orderId, filler, 任意 fillTxHash)
    // 的证书，走 OrderBook.verifyAndSettle 的未指派 fallback 把别人的 escrow 提走。
    //
    // 思想文档（flash security bridge.md）第 2 条明确要求"由治理委员会维护各验证域的
    // 验证者集合及其状态"。因此这里把两件事解耦：
    //   · Solver 接单权 —— 保持无许可（任何人都能垫资赚手续费）
    //   · 验证者签名权 —— 由治理委员会白名单决定
    // 未列入白名单的 solver 仍可 fill、仍能凭他人签发的证书提款，但其自己的签名
    // 不计入结算门限。
    mapping(address => bool) public approvedValidator;
    address[] private _validatorList;

    /// @notice 当前有效的验证者数量（approvedValidator 为 true 的个数）
    /// @dev 2026-10-27：改为维护计数，而不是在 getValidatorCount() 里遍历 + 双冷 SLOAD。
    ///      原因：ThresholdSigVerifier 的弃权可行性检查（_requireFeasible）在**结算热路径**
    ///      上读这个数，遍历 50 个验证者要两份冷 SLOAD/人 ≈ 210k gas —— 比整笔结算还贵。
    ///      语义与原来完全一致（只统计白名单，不统计 active），只把 O(n) 变成 O(1)。
    uint256 public approvedValidatorCount;

    // ========== 事件 ==========
    event SolverRegistered(address indexed solver, uint256 stake);
    event SolverDeactivated(address indexed solver);
    event SolverReactivated(address indexed solver);
    event StakeAdded(address indexed solver, uint256 amount);
    event UnstakeRequested(address indexed solver, uint256 amount, uint256 unlockAt);
    event UnstakeCompleted(address indexed solver, uint256 amount);
    event Slashed(address indexed solver, uint256 amount, address slasher);
    event CapacitySet(address indexed solver, uint256 chainId, uint256 capacity);
    event ChainSupportUpdated(address indexed solver, uint256 chainId, bool supported);
    event ConfigUpdated(uint256 minStake, uint256 unstakeDelay, uint256 maxChainsPerSolver);
    event ReputationUpdated(address indexed solver, uint256 oldScore, uint256 newScore, string reason);

    modifier onlyGovernance() {
        require(msg.sender == governance, "Only governance");
        _;
    }

    modifier onlyOrderBook() {
        require(msg.sender == orderBook, "Only OrderBook");
        _;
    }

    constructor(uint256 _minStake, uint256 _unstakeDelay, uint256 _maxChainsPerSolver) {
        minStake = _minStake;
        unstakeDelay = _unstakeDelay;
        maxChainsPerSolver = _maxChainsPerSolver;
        governance = msg.sender;
    }

    // ========== Solver 注册 ==========

    /**
     * @notice 注册成为 Solver，需附带最低质押
     */
    function register(uint256[] calldata supportedChainIds, uint256[] calldata initialCapacities)
        external
        payable
        returns (bool)
    {
        require(!_solvers[msg.sender].active && _solvers[msg.sender].registeredAt == 0, "Already registered");
        require(msg.value >= minStake, "Insufficient stake");
        require(supportedChainIds.length <= maxChainsPerSolver, "Too many chains");
        require(supportedChainIds.length == initialCapacities.length, "Length mismatch");

        SolverInfo storage s = _solvers[msg.sender];
        s.solver = msg.sender;
        s.stake = msg.value;
        s.active = true;
        s.registeredAt = block.timestamp;
        s.reputation = 5000; // 初始信誉分

        for (uint256 i = 0; i < supportedChainIds.length; i++) {
            require(initialCapacities[i] > 0, "Zero capacity");
            s.supportedChains[supportedChainIds[i]] = true;
            s.capacity[supportedChainIds[i]] = initialCapacities[i];
            emit ChainSupportUpdated(msg.sender, supportedChainIds[i], true);
            emit CapacitySet(msg.sender, supportedChainIds[i], initialCapacities[i]);
        }

        _solverList.push(msg.sender);
        emit SolverRegistered(msg.sender, msg.value);
        return true;
    }

    // ========== 质押管理 ==========

    function addStake() external payable {
        SolverInfo storage s = _solvers[msg.sender];
        require(s.active, "Not active");
        s.stake += msg.value;
        emit StakeAdded(msg.sender, msg.value);
    }

    function requestUnstake(uint256 amount) external {
        SolverInfo storage s = _solvers[msg.sender];
        require(s.active, "Not active");
        require(amount <= s.stake - minStake, "Below min stake");
        require(unstakeRequests[msg.sender].amount == 0, "Pending unstake");

        s.stake -= amount;
        unstakeRequests[msg.sender] = UnstakeRequest({
            amount: amount,
            unlockAt: block.timestamp + unstakeDelay
        });
        emit UnstakeRequested(msg.sender, amount, block.timestamp + unstakeDelay);
    }

    function completeUnstake() external {
        UnstakeRequest memory req = unstakeRequests[msg.sender];
        require(req.amount > 0, "No pending request");
        require(block.timestamp >= req.unlockAt, "Still locked");

        delete unstakeRequests[msg.sender];

        (bool ok,) = msg.sender.call{value: req.amount}("");
        require(ok, "ETH transfer failed");
        emit UnstakeCompleted(msg.sender, req.amount);
    }

    // ========== 罚没（仅治理委员会） ==========

    /**
     * @notice 罚没违规 Solver 的质押
     * @dev 由治理委员会在验证者网络达成共识后调用
     * @param solver   被罚没的 Solver
     * @param amount   罚没金额
     */
    function slash(address solver, uint256 amount, uint256 /* reason */) external onlyGovernance {
        SolverInfo storage s = _solvers[solver];
        require(s.active || s.registeredAt != 0, "Not registered");
        require(s.stake >= amount, "Insufficient stake");

        s.stake -= amount;
        if (s.stake < minStake) {
            s.active = false;
            emit SolverDeactivated(solver);
        }

        // 罚没资金分配: 一半进保险池，一半进治理金库
        uint256 half = amount / 2;
        if (insurancePool != address(0) && half > 0) {
            IInsurancePool(insurancePool).donateToInsurancePool{value: half}();
        }
        uint256 remainder = amount - half;
        if (remainder > 0) {
            (bool okGov,) = governance.call{value: remainder}("");
            require(okGov, "Slash transfer failed");
        }
        emit Slashed(solver, amount, msg.sender);
    }

    // ========== 容量管理（OrderBook 调用） ==========

    // Admission epochs are source block buckets, independent of certificate epochs.
    uint256 public constant QUOTA_EPOCH_BLOCKS = 8;
    struct EpochQuota {
        bool configured;
        uint256 maxClaims;
        uint256 maxPrincipal;
        uint256 usedClaims;
        uint256 usedPrincipal;
    }
    event EpochQuotaSet(address indexed solver, uint256 indexed chainId, uint256 indexed epoch,
                        uint256 claims, uint256 principal);

    function quotaEpoch() public view returns (uint256) {
        return block.number / QUOTA_EPOCH_BLOCKS;
    }

    /// @notice Opt in for a future epoch. Once it starts the announced limits are immutable.
    function setEpochQuota(uint256 chainId, uint256 epoch, uint256 claims, uint256 principal) external {
        SolverInfo storage solver = _solvers[msg.sender];
        require(solver.active && solver.supportedChains[chainId], "Unsupported solver route");
        require(epoch > quotaEpoch(), "Epoch already started");
        epochQuotas[msg.sender][chainId][epoch] = EpochQuota(true, claims, principal, 0, 0);
        emit EpochQuotaSet(msg.sender, chainId, epoch, claims, principal);
    }

    function _availableCapacity(address solver, uint256 chainId) internal view returns (uint256) {
        uint256 capacity = _solvers[solver].capacity[chainId];
        EpochQuota storage q = epochQuotas[solver][chainId][quotaEpoch()];
        if (!q.configured) return capacity;
        if (q.usedClaims >= q.maxClaims) return 0;
        uint256 left = q.maxPrincipal - q.usedPrincipal;
        return left < capacity ? left : capacity;
    }

    function consumeCapacity(address solver, uint256 chainId, uint256 amount) external onlyOrderBook {
        SolverInfo storage s = _solvers[solver];
        require(s.active, "Solver not active");
        require(s.supportedChains[chainId], "Chain not supported");
        require(s.capacity[chainId] >= amount, "Insufficient capacity");
        EpochQuota storage q = epochQuotas[solver][chainId][quotaEpoch()];
        if (q.configured) {
            require(q.usedClaims < q.maxClaims && amount <= q.maxPrincipal - q.usedPrincipal, "Epoch quota exceeded");
            q.usedClaims++;
            q.usedPrincipal += amount;
        }
        s.capacity[chainId] -= amount;
    }

    function restoreCapacity(address solver, uint256 chainId, uint256 amount) external onlyOrderBook {
        SolverInfo storage s = _solvers[solver];
        s.capacity[chainId] += amount;
    }

    // ========== Solver 自管理 ==========

    /// @notice Solver 设置自己的 HTTP 端点（验证者网络用于推送签名和分配通知）
    function setEndpoint(string calldata endpoint) external {
        SolverInfo storage s = _solvers[msg.sender];
        require(s.active, "Not active");
        solverEndpoints[msg.sender] = endpoint;
    }

    /// @notice 查询 Solver 的 HTTP 端点
    function getSolverEndpoint(address solver) external view returns (string memory) {
        return solverEndpoints[solver];
    }

    function updateSupportedChains(uint256[] calldata chainIds, bool[] calldata supported) external {
        SolverInfo storage s = _solvers[msg.sender];
        require(s.active, "Not active");
        require(chainIds.length == supported.length, "Length mismatch");

        for (uint256 i = 0; i < chainIds.length; i++) {
            s.supportedChains[chainIds[i]] = supported[i];
            if (!supported[i]) {
                s.capacity[chainIds[i]] = 0;
            }
            emit ChainSupportUpdated(msg.sender, chainIds[i], supported[i]);
        }
    }

    function setCapacity(uint256 chainId, uint256 newCapacity) external {
        SolverInfo storage s = _solvers[msg.sender];
        require(s.active, "Not active");
        require(s.supportedChains[chainId], "Chain not supported");
        s.capacity[chainId] = newCapacity;
        emit CapacitySet(msg.sender, chainId, newCapacity);
    }

    function deactivate() external {
        SolverInfo storage s = _solvers[msg.sender];
        require(s.active, "Not active");
        s.active = false;
        emit SolverDeactivated(msg.sender);
    }

    function reactivate() external {
        SolverInfo storage s = _solvers[msg.sender];
        require(!s.active && s.registeredAt != 0, "Cannot reactivate");
        require(s.stake >= minStake, "Stake below minimum");
        s.active = true;
        emit SolverReactivated(msg.sender);
    }

    // ========== 验证者白名单（治理维护） ==========

    event ValidatorApproved(address indexed validator, bool approved);

    /**
     * @notice 治理：批准 / 撤销某地址的验证者签名权
     * @dev 只有已注册的 solver 才能被批准（验证者需自己跑节点、持有质押）。
     *      撤销后其签名立刻不再计入结算门限（ThresholdSigVerifier 实时读链）。
     */
    function setValidator(address validator, bool approved) external onlyGovernance {
        require(validator != address(0), "Zero validator");
        if (approved) {
            require(_solvers[validator].registeredAt != 0, "Not a registered solver");
            if (!approvedValidator[validator]) {
                approvedValidator[validator] = true;
                approvedValidatorCount += 1;
                _validatorList.push(validator);
            }
        } else {
            require(approvedValidator[validator], "Not approved");
            approvedValidator[validator] = false;
            approvedValidatorCount -= 1;
        }
        emit ValidatorApproved(validator, approved);
    }

    /**
     * @notice 治理：批量批准验证者（部署引导用，避免 N 次治理交易）
     */
    function setValidatorsBatch(address[] calldata validators) external onlyGovernance {
        for (uint256 i = 0; i < validators.length; i++) {
            address v = validators[i];
            require(v != address(0), "Zero validator");
            require(_solvers[v].registeredAt != 0, "Not a registered solver");
            if (!approvedValidator[v]) {
                approvedValidator[v] = true;
                approvedValidatorCount += 1;
                _validatorList.push(v);
                emit ValidatorApproved(v, true);
            }
        }
    }

    /// @notice 当前生效的验证者数量（剔除已撤销的）
    /// @dev O(1)：计数在 setValidator / setValidatorsBatch 中维护。
    function getValidatorCount() external view returns (uint256) {
        return approvedValidatorCount;
    }

    /**
     * @notice 结算证书验签判据：同时满足「治理白名单」与「当前 active」
     * @dev 与 `isActiveSolver` 的区别是本次修复的核心 —— 后者只代表"注册过"，
     *      前者代表"治理委员会认可其验证者身份"。
     */
    function isValidator(address account) external view returns (bool) {
        return approvedValidator[account] && _solvers[account].active;
    }

    /// @notice 全量导出验证者地址（供链下节点检查自己是否在集合内）
    function getValidators() external view returns (address[] memory out) {
        uint256 n = 0;
        for (uint256 i = 0; i < _validatorList.length; i++) {
            if (approvedValidator[_validatorList[i]]) n++;
        }
        out = new address[](n);
        uint256 k = 0;
        for (uint256 i = 0; i < _validatorList.length; i++) {
            if (approvedValidator[_validatorList[i]]) {
                out[k++] = _validatorList[i];
            }
        }
    }

    // ========== 治理 ==========

    function updateConfig(uint256 _minStake, uint256 _unstakeDelay, uint256 _maxChainsPerSolver)
        external
        onlyGovernance
    {
        minStake = _minStake;
        unstakeDelay = _unstakeDelay;
        maxChainsPerSolver = _maxChainsPerSolver;
        emit ConfigUpdated(_minStake, _unstakeDelay, _maxChainsPerSolver);
    }

    function setOrderBook(address _orderBook) external onlyGovernance {
        require(_orderBook != address(0), "Zero address");
        orderBook = _orderBook;
    }

    function setInsurancePool(address _insurancePool) external onlyGovernance {
        insurancePool = _insurancePool;
    }

    function setReputationVerifier(address _verifier) external onlyGovernance {
        require(_verifier != address(0), "Zero address");
        reputationVerifier = _verifier;
    }

    function transferGovernance(address newGov) external onlyGovernance {
        require(newGov != address(0), "Zero address");
        governance = newGov;
    }

    // ========== 查询 ==========

    function isActiveSolver(address solver) external view returns (bool) {
        return _solvers[solver].active;
    }

    function getSolverCapacity(address solver, uint256 chainId) external view returns (uint256) {
        return _availableCapacity(solver, chainId);
    }

    function isChainSupported(address solver, uint256 chainId) external view returns (bool) {
        return _solvers[solver].supportedChains[chainId];
    }

    function getSolverStake(address solver) external view returns (uint256) {
        return _solvers[solver].stake;
    }

    function getSolverInfo(address solver)
        external
        view
        returns (
            uint256 stake,
            bool active,
            uint256 registeredAt
        )
    {
        SolverInfo storage s = _solvers[solver];
        return (s.stake, s.active, s.registeredAt);
    }

    function getSolverCount() external view returns (uint256) {
        return _solverList.length;
    }

    function getSolverAt(uint256 index) external view returns (address) {
        return _solverList[index];
    }

    // ========== 批量查询（验证者网络用） ==========

    /// @notice 返回所有活跃 Solver 的地址、质押、信誉（用于确定性选择算法）
    /// @dev 返回三个等长数组，按 _solverList 顺序
    // ========== 费率折让（2026-10-24 新增） ==========

    event DiscountUpdated(address indexed solver, uint256 discountBps);

    /// @notice Solver 自主登记费率折让（bps，最大 500 = 5%）
    function setDiscount(uint256 bps) external {
        SolverInfo storage s = _solvers[msg.sender];
        require(s.active, "Not active");
        require(bps <= 500, "Discount too large");
        s.discountBps = bps;
        emit DiscountUpdated(msg.sender, bps);
    }

    /// @notice 读取某个 solver 登记的折让
    function getDiscount(address solver) external view returns (uint256) {
        return _solvers[solver].discountBps;
    }

    /// @notice 一次性返回选主所需的全部链上数据（含指定链的容量与支持标记）
    /// @dev 2026-10-24（M1）：选主需要 交易域 + 可服务额度 + 质押 + 信誉 + 折让。
    ///      逐个 solver 调用会产生 2N 次串行 RPC（实测把选主路径拖慢约 1 s），
    ///      因此这里一次返回全部 6 个数组。
    function getAllActiveSolversForChain(uint256 chainId) external view returns (
        address[] memory addrs,
        uint256[] memory stakes,
        uint256[] memory reputations,
        uint256[] memory discounts,
        uint256[] memory capacities,
        bool[] memory supported
    ) {
        uint256 n = _solverList.length;
        uint256 cnt = 0;
        for (uint256 i = 0; i < n; i++) {
            if (_solvers[_solverList[i]].active) cnt++;
        }
        addrs = new address[](cnt);
        stakes = new uint256[](cnt);
        reputations = new uint256[](cnt);
        discounts = new uint256[](cnt);
        capacities = new uint256[](cnt);
        supported = new bool[](cnt);
        uint256 k = 0;
        for (uint256 i = 0; i < n; i++) {
            address s = _solverList[i];
            SolverInfo storage si = _solvers[s];
            if (!si.active) continue;
            addrs[k] = s;
            stakes[k] = si.stake;
            reputations[k] = si.reputation;
            discounts[k] = si.discountBps;
            capacities[k] = _availableCapacity(s, chainId);
            supported[k] = si.supportedChains[chainId];
            k++;
        }
    }

    /// @notice 批量读取全部活跃 solver 的折让（2026-10-24）
    /// @dev 选主时为每个 solver 单独发一次视图调用会把选主路径拖慢约 1 s
    ///      （5 次串行 RPC），实测 T_exec 从 5.0 s 退化到 6.75 s。这里一次返回全部。
    function getAllDiscounts() external view returns (address[] memory, uint256[] memory) {
        uint256 n = _solverList.length;
        uint256 cnt = 0;
        for (uint256 i = 0; i < n; i++) {
            if (_solvers[_solverList[i]].active) cnt++;
        }
        address[] memory addrs = new address[](cnt);
        uint256[] memory bps = new uint256[](cnt);
        uint256 k = 0;
        for (uint256 i = 0; i < n; i++) {
            address s = _solverList[i];
            if (!_solvers[s].active) continue;
            addrs[k] = s;
            bps[k] = _solvers[s].discountBps;
            k++;
        }
        return (addrs, bps);
    }

    function getAllActiveSolvers() external view returns (
        address[] memory solvers,
        uint256[] memory stakes,
        uint256[] memory reputations
    ) {
        // 先数一遍活跃数量
        uint256 activeCount = 0;
        for (uint256 i = 0; i < _solverList.length; i++) {
            if (_solvers[_solverList[i]].active) {
                activeCount++;
            }
        }

        solvers = new address[](activeCount);
        stakes = new uint256[](activeCount);
        reputations = new uint256[](activeCount);

        uint256 idx = 0;
        for (uint256 i = 0; i < _solverList.length; i++) {
            address s = _solverList[i];
            if (_solvers[s].active) {
                solvers[idx] = s;
                stakes[idx] = _solvers[s].stake;
                reputations[idx] = _solvers[s].reputation;
                idx++;
            }
        }
    }

    // ========== 信誉系统 ==========

    /// @notice 查询 Solver 信誉分
    function getReputation(address solver) external view returns (uint256) {
        return _solvers[solver].reputation;
    }

    /// @notice OrderBook 调用: 记录一次成功的 fill (+10)
    function recordFillSuccess(address solver) external onlyOrderBook {
        SolverInfo storage s = _solvers[solver];
        uint256 oldScore = s.reputation;
        s.successfulFills++;
        if (s.reputation < 9900) {
            s.reputation += 10;
        } else {
            s.reputation = 10000;
        }
        emit ReputationUpdated(solver, oldScore, s.reputation, "fill_success");
    }

    /// @notice OrderBook 调用: 记录一次超时未 fill (-50)
    // ===== 2026-10-28 经济模型：被选举未履约的质押罚没 =====
    // 触发事实（链上可证）：已 assignSolver（winnerConfirmed）+ 超过 timeout+grace 仍无 fill
    // 处罚：从质押扣 (psi*amount + fee)，计入 collectedPenalties（不对外转帐，避免引入外部调用风险）
    uint256 public nonFillPenaltyBps = 500;      // psi = 5%
    uint256 public collectedPenalties;           // 累计罚没（可观测）
    uint256 public collateralCoverageBps = 10000; // theta = 1.0

    mapping(address => mapping(uint256 => mapping(uint256 => EpochQuota))) public epochQuotas;

    event NonFillPenalized(address indexed solver, uint256 amount, uint256 fee, uint256 penalty);

    function setNonFillPenaltyBps(uint256 bps) external onlyGovernance {
        require(bps <= 2000, "Penalty too high");
        nonFillPenaltyBps = bps;
    }

    function setCollateralCoverageBps(uint256 bps) external onlyGovernance {
        require(bps > 0, "Zero coverage");
        collateralCoverageBps = bps;
    }

    /// @notice 订单上限由质押覆盖封顶：v <= theta * stake
    function maxOrderValue(address solver) public view returns (uint256) {
        return (_solvers[solver].stake * collateralCoverageBps) / 10000;
    }

    /// @notice 被选举却未履约：扣质押并记录，供治理/保险池结算
    function penalizeNonFill(address solver, uint256 amount, uint256 fee) external onlyOrderBook {
        SolverInfo storage sv = _solvers[solver];
        uint256 penalty = (amount * nonFillPenaltyBps) / 10000 + fee;
        if (penalty > sv.stake) {
            penalty = sv.stake;
        }
        if (penalty > 0) {
            sv.stake -= penalty;
            collectedPenalties += penalty;
            emit NonFillPenalized(solver, amount, fee, penalty);
        }
    }

    function recordFillFailure(address solver) external onlyOrderBook {
        SolverInfo storage s = _solvers[solver];
        uint256 oldScore = s.reputation;
        s.failedFills++;
        if (s.reputation >= 50) {
            s.reputation -= 50;
        } else {
            s.reputation = 0;
        }
        emit ReputationUpdated(solver, oldScore, s.reputation, "fill_timeout");
    }

    /// @notice Governance 调用: 手动调整信誉分 (用于双签/缺席等链下检测到的行为)
    function updateReputation(address solver, uint256 newScore, string calldata reason) external onlyGovernance {
        require(newScore <= 10000, "Score exceeds max");
        SolverInfo storage s = _solvers[solver];
        uint256 oldScore = s.reputation;
        s.reputation = newScore;
        emit ReputationUpdated(solver, oldScore, newScore, reason);
    }

    /// @notice 验证者网络门限签名批量更新信誉（共识参与 + 行为积分）
    /// @param solvers    要更新的 Solver 地址数组
    /// @param deltas     信誉变化量（有符号整数，正值加分负值减分）
    /// @param nonce      防重放序号
    /// @param signatures  验证者网络门限签名 (N × 65 bytes ECDSA, 地址升序)
    function batchReputationUpdate(
        address[] calldata solvers,
        int256[] calldata deltas,
        uint256 nonce,
        bytes calldata signatures
    ) external {
        require(solvers.length == deltas.length, "Length mismatch");
        require(!usedNonces[nonce], "Nonce already used");
        usedNonces[nonce] = true;

        // 门限签名验证: EIP-191 over keccak256(abi.encodePacked(solvers, deltas, nonce, chainId))
        bytes32 innerHash = keccak256(abi.encodePacked(solvers, deltas, nonce, block.chainid));
        bytes32 msgHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", innerHash));
        require(reputationVerifier != address(0), "Verifier not set");
        bool valid = IReputationVerifier(reputationVerifier).verifyMessage(msgHash, signatures);
        require(valid, "Invalid reputation proof");

        for (uint256 i = 0; i < solvers.length; i++) {
            address solver = solvers[i];
            int256 delta = deltas[i];
            uint256 oldScore = _solvers[solver].reputation;
            if (delta > 0) {
                uint256 add = uint256(delta);
                if (_solvers[solver].reputation + add > 10000) {
                    _solvers[solver].reputation = 10000;
                } else {
                    _solvers[solver].reputation += add;
                }
            } else if (delta < 0) {
                uint256 sub = uint256(-delta);
                if (_solvers[solver].reputation >= sub) {
                    _solvers[solver].reputation -= sub;
                } else {
                    _solvers[solver].reputation = 0;
                }
            }
            emit ReputationUpdated(solver, oldScore, _solvers[solver].reputation, "batch_update");
        }
    }

}
