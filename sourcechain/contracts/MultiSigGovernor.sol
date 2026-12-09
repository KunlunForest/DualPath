// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title MultiSigGovernor
 * @notice M-of-N 多签治理合约 —— 所有协议合约的 governance 地址
 *
 * 委员会成员通过「提案 → 确认 → 执行」流程管理：
 *  - 验证者主公钥（BLSThresholdVerifier.updateGroupPublicKey）
 *  - Solver 注册表参数 & 罚没（SolverRegistry）
 *  - 费用参数 & 结算验证器（OrderBook）
 *  - 治理权转移（所有合约）
 *
 * 合约本身也通过提案自我治理：新增/移除成员、修改门限。
 *
 * 安全特性：
 *  - 重入保护：先标记 executed 再执行外部调用
 *  - 移除成员不可使 threshold > 剩余人数
 *  - 构造函数校验零地址、重复、threshold 范围
 */
contract MultiSigGovernor {
    // ========== 存储 ==========

    address[] public owners;
    mapping(address => bool) public isOwner;
    uint256 public threshold;
    uint256 public nonce;

    struct Proposal {
        address[] targets;
        uint256[] values;
        bytes[] calldatas;
        string description;
        uint256 createdAt;
        bool executed;
    }

    mapping(uint256 => Proposal) private _proposals;
    mapping(uint256 => mapping(address => bool)) public confirmations;
    mapping(uint256 => uint256) public confirmationCounts;

    // ========== 事件 ==========

    event ProposalCreated(
        uint256 indexed proposalId,
        address indexed proposer,
        string description
    );
    event Confirmation(uint256 indexed proposalId, address indexed owner);
    event Revocation(uint256 indexed proposalId, address indexed owner);
    event Execution(uint256 indexed proposalId);
    event OwnerAdded(address indexed newOwner);
    event OwnerRemoved(address indexed removedOwner);
    event ThresholdChanged(uint256 oldThreshold, uint256 newThreshold);

    // ========== 修饰符 ==========

    modifier onlyOwner() {
        require(isOwner[msg.sender], "Not owner");
        _;
    }

    modifier onlySelf() {
        require(msg.sender == address(this), "Only self");
        _;
    }

    modifier proposalExists(uint256 proposalId) {
        require(proposalId < nonce, "Proposal does not exist");
        _;
    }

    modifier notExecuted(uint256 proposalId) {
        require(!_proposals[proposalId].executed, "Already executed");
        _;
    }

    modifier notConfirmed(uint256 proposalId) {
        require(!confirmations[proposalId][msg.sender], "Already confirmed");
        _;
    }

    // ========== 构造函数 ==========

    constructor(address[] memory _owners, uint256 _threshold) {
        require(_owners.length > 0, "Empty owners");
        require(_threshold > 0 && _threshold <= _owners.length, "Invalid threshold");

        for (uint256 i = 0; i < _owners.length; i++) {
            address owner = _owners[i];
            require(owner != address(0), "Zero address owner");
            require(!isOwner[owner], "Duplicate owner");
            isOwner[owner] = true;
            owners.push(owner);
        }
        threshold = _threshold;
    }

    // ========== 接收 ETH ==========

    receive() external payable {}

    // ========== 提案 ==========

    /**
     * @notice 提交治理提案
     * @param targets      目标合约地址数组
     * @param values       随调用发送的 ETH 数量
     * @param calldatas    编码后的函数调用
     * @param description  提案描述
     * @return proposalId  提案 ID
     */
    function submitProposal(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata calldatas,
        string calldata description
    ) external onlyOwner returns (uint256 proposalId) {
        require(targets.length > 0, "Empty targets");
        require(targets.length == values.length, "Length mismatch: values");
        require(targets.length == calldatas.length, "Length mismatch: calldatas");

        proposalId = nonce;
        nonce += 1;

        Proposal storage p = _proposals[proposalId];
        p.targets = targets;
        p.values = values;
        p.calldatas = calldatas;
        p.description = description;
        p.createdAt = block.timestamp;

        emit ProposalCreated(proposalId, msg.sender, description);
    }

    // ========== 确认 / 撤销 ==========

    function confirmProposal(uint256 proposalId)
        external
        onlyOwner
        proposalExists(proposalId)
        notExecuted(proposalId)
        notConfirmed(proposalId)
    {
        confirmations[proposalId][msg.sender] = true;
        confirmationCounts[proposalId] += 1;
        emit Confirmation(proposalId, msg.sender);
    }

    function revokeConfirmation(uint256 proposalId)
        external
        onlyOwner
        proposalExists(proposalId)
        notExecuted(proposalId)
    {
        require(confirmations[proposalId][msg.sender], "Not confirmed");
        confirmations[proposalId][msg.sender] = false;
        confirmationCounts[proposalId] -= 1;
        emit Revocation(proposalId, msg.sender);
    }

    // ========== 执行 ==========

    /**
     * @notice 执行已达门限的提案（任意人可调用）
     * @dev 先标记 executed 再执行外部调用，防止重入
     */
    function executeProposal(uint256 proposalId)
        external
        proposalExists(proposalId)
        notExecuted(proposalId)
    {
        require(confirmationCounts[proposalId] >= threshold, "Not enough confirmations");

        Proposal storage p = _proposals[proposalId];
        p.executed = true;

        for (uint256 i = 0; i < p.targets.length; i++) {
            (bool success, bytes memory returndata) =
                p.targets[i].call{value: p.values[i]}(p.calldatas[i]);
            if (!success) {
                // 解码 revert 原因并抛出
                if (returndata.length > 0) {
                    assembly {
                        let returndata_size := mload(returndata)
                        revert(add(32, returndata), returndata_size)
                    }
                } else {
                    revert("Execution failed");
                }
            }
        }

        emit Execution(proposalId);
    }

    // ========== 内部治理（仅通过提案调用自身）==========

    function addOwner(address newOwner) external onlySelf {
        require(newOwner != address(0), "Zero address");
        require(!isOwner[newOwner], "Already owner");
        isOwner[newOwner] = true;
        owners.push(newOwner);
        emit OwnerAdded(newOwner);
    }

    function removeOwner(address owner) external onlySelf {
        require(isOwner[owner], "Not owner");
        require(owners.length - 1 >= threshold, "Would break threshold");

        isOwner[owner] = false;
        for (uint256 i = 0; i < owners.length; i++) {
            if (owners[i] == owner) {
                owners[i] = owners[owners.length - 1];
                owners.pop();
                break;
            }
        }
        emit OwnerRemoved(owner);
    }

    function changeThreshold(uint256 newThreshold) external onlySelf {
        require(newThreshold > 0 && newThreshold <= owners.length, "Invalid threshold");
        uint256 old = threshold;
        threshold = newThreshold;
        emit ThresholdChanged(old, newThreshold);
    }

    // ========== 查询 ==========

    function getOwners() external view returns (address[] memory) {
        return owners;
    }

    function getOwnerCount() external view returns (uint256) {
        return owners.length;
    }

    function getProposalCount() external view returns (uint256) {
        return nonce;
    }

    function getProposal(uint256 proposalId)
        external
        view
        proposalExists(proposalId)
        returns (
            address[] memory targets,
            uint256[] memory values,
            bytes[] memory calldatas_,
            string memory description,
            uint256 createdAt,
            bool executed
        )
    {
        Proposal storage p = _proposals[proposalId];
        return (p.targets, p.values, p.calldatas, p.description, p.createdAt, p.executed);
    }
}
