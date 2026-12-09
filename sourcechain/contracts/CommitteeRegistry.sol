// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import "./BLS12381.sol";

/// @notice Immutable epoch membership and stake retained through all open orders.
contract CommitteeRegistry {
    struct Epoch {
        address[] members;
        // 2026-11-23 (gas): quorum/faultBound/retiredAt/openOrders 同槽。
        // epoch() 的冷 SLOAD 由 5 次降为 3 次；openOrder 的 0->1 写入由 22.1k 降为 5k。
        uint16 quorum;
        uint16 faultBound;
        uint64 retiredAt;
        uint64 openOrders;
        bytes32 policyHash;
    }
    mapping(uint256 => Epoch) private epochs;
    mapping(address => bytes) public publicKeys;
    mapping(address => uint256) public stake;
    mapping(address => uint256[]) private membership;
    mapping(uint256 => mapping(address => uint256)) public indexPlusOne;
    mapping(bytes32 => mapping(address => bool)) public punished;
    mapping(address => uint256) public credit;
    uint256 public currentEpoch;
    uint256 public immutable minimumStake;
    uint256 public immutable evidenceWindow;
    address public immutable governance;
    address public verifier;
    address public accountability;
    event EpochCreated(uint256 indexed epoch, uint256 count, uint256 quorum, bytes32 policyHash);
    event KeyRegistered(address indexed member, bytes publicKey);
    event EquivocationSlashed(
        uint256 indexed epoch, bytes32 indexed evidenceId, address indexed member, uint256 amount
    );

    constructor(uint256 minimum, uint256 window) {
        require(minimum > 0 && window > 0, "Invalid bond policy");
        governance = msg.sender;
        minimumStake = minimum;
        evidenceWindow = window;
    }
    modifier onlyGovernance() {
        require(msg.sender == governance, "Only governance");
        _;
    }

    function bind(address v, address a) external onlyGovernance {
        require(verifier == address(0) && v != address(0) && a != address(0), "Already bound/zero");
        verifier = v;
        accountability = a;
    }

    function registrationDigest(address registrant, bytes memory key) public view returns (bytes32) {
        return
            keccak256(
                abi.encode("DualPath BLS registration v2", block.chainid, address(this), registrant, keccak256(key))
            );
    }

    function register(bytes calldata key, bytes calldata pop, bytes calldata bindingProof) external payable {
        require(publicKeys[msg.sender].length == 0, "Key immutable; use a new identity for rotation");
        require(msg.value >= minimumStake, "Insufficient bond");
        require(BLS12381.verify(key, BLS12381.compressPublicKey(key), pop, true), "Invalid PoP");
        require(
            BLS12381.verify(key, abi.encodePacked(registrationDigest(msg.sender, key)), bindingProof, false),
            "Key not bound to registrant"
        );
        publicKeys[msg.sender] = key;
        stake[msg.sender] += msg.value;
        emit KeyRegistered(msg.sender, key);
    }

    function addStake() external payable {
        require(publicKeys[msg.sender].length != 0, "Not registered");
        stake[msg.sender] += msg.value;
    }

    function createEpoch(address[] calldata members, uint16 q, uint16 f, bytes32 policy)
        external
        onlyGovernance
        returns (uint256 id)
    {
        uint256 n = members.length;
        require(
            n > 0 && n <= 256 && q > 0 && q <= n && 2 * uint256(q) > n + uint256(f) && uint256(q) + f <= n,
            "Unsafe quorum"
        );
        require(policy != bytes32(0), "Empty finality policy");
        if (currentEpoch != 0) epochs[currentEpoch].retiredAt = uint64(block.timestamp);
        id = ++currentEpoch;
        Epoch storage e = epochs[id];
        e.quorum = q;
        e.faultBound = f;
        e.policyHash = policy;
        for (uint256 i; i < n; ++i) {
            address who = members[i];
            require(stake[who] >= minimumStake && publicKeys[who].length == 128, "Unbonded member");
            require(indexPlusOne[id][who] == 0, "Duplicate identity");
            bytes32 keyHash = keccak256(publicKeys[who]);
            for (uint256 j; j < i; ++j) {
                require(keccak256(publicKeys[members[j]]) != keyHash, "Duplicate public key");
            }
            e.members.push(who);
            indexPlusOne[id][who] = i + 1;
            membership[who].push(id);
        }
        emit EpochCreated(id, n, q, policy);
    }

    function epoch(uint256 id)
        external
        view
        returns (uint256 n, uint256 q, uint256 f, bytes32 policy, uint256 open, uint256 retired)
    {
        Epoch storage e = epochs[id];
        return (e.members.length, e.quorum, e.faultBound, e.policyHash, e.openOrders, e.retiredAt);
    }

    function member(uint256 id, uint256 index) external view returns (address who, bytes memory key) {
        who = epochs[id].members[index];
        return (who, publicKeys[who]);
    }

    function openOrder(uint256 id) external {
        require(msg.sender == verifier && id == currentEpoch && id != 0, "Invalid epoch opener");
        ++epochs[id].openOrders;
    }

    function closeOrder(uint256 id) external {
        require(msg.sender == verifier && epochs[id].openOrders > 0, "Invalid epoch closer");
        --epochs[id].openOrders;
        if (epochs[id].openOrders == 0 && epochs[id].retiredAt != 0) epochs[id].retiredAt = uint64(block.timestamp);
    }

    function withdraw() external {
        uint256[] storage ids = membership[msg.sender];
        for (uint256 i; i < ids.length; ++i) {
            Epoch storage e = epochs[ids[i]];
            require(
                ids[i] != currentEpoch && e.retiredAt != 0 && e.openOrders == 0
                    && block.timestamp >= uint256(e.retiredAt) + evidenceWindow,
                "Outstanding committee liability"
            );
        }
        uint256 amount = stake[msg.sender];
        stake[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");
    }

    function slash(uint256 id, uint256 bitmap, bytes32 evidenceId, address reporter) external {
        require(msg.sender == accountability, "Only accountability manager");
        Epoch storage e = epochs[id];
        require(e.members.length > 0, "Unknown epoch");
        for (uint256 i; i < e.members.length; ++i) {
            if ((bitmap & (uint256(1) << i)) == 0) continue;
            address who = e.members[i];
            if (punished[evidenceId][who]) continue;
            punished[evidenceId][who] = true;
            uint256 amount = stake[who] < minimumStake ? stake[who] : minimumStake;
            stake[who] -= amount;
            uint256 reward = amount / 10;
            credit[reporter] += reward;
            credit[governance] += amount - reward;
            emit EquivocationSlashed(id, evidenceId, who, amount);
        }
    }

    function withdrawCredit() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");
    }
}
