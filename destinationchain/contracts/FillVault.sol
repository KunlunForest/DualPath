// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Destination prepayment with source order commitment binding.
/// Hash equality binds the exact terms; it does NOT prove source escrow exists.
/// Source existence, canonicality and finality still require the original observer
/// and committee. Legacy unbound fill entry points always revert.
contract FillVault {
    // ========== 流动性追踪 ==========
    mapping(address => mapping(address => uint256)) private _balances;  // solver => token => balance
    mapping(address => uint256) private _ethBalances;                   // solver => ETH balance

    // 防重复 fill
    mapping(bytes32 => bool) public filledOrders;

    /// Legacy getter: exact committed source amount replaces the unrelated floor.
    uint256 public constant minFillAmount = 0;

    address public owner;

    // ========== 事件 ==========
    event Deposited(address indexed solver, address token, uint256 amount);
    event Withdrawn(address indexed solver, address token, uint256 amount);
    event OrderFilled(
        bytes32 indexed orderId,
        address indexed solver,
        address token,
        uint256 amount,
        address recipient,
        uint256 sourceChainId,
        bytes32 fillTxHash
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    // ========== Solver 流动性管理 ==========

    /**
     * @notice Solver 存入原生币作为流动性
     */
    function depositETH() external payable {
        require(msg.value > 0, "Zero deposit");
        _ethBalances[msg.sender] += msg.value;
        emit Deposited(msg.sender, address(0), msg.value);
    }

    /**
     * @notice Solver 存入 ERC20 作为流动性
     * @dev 调用前需 approve 本合约
     */
    function depositERC20(address token, uint256 amount) external {
        require(token != address(0), "Use depositETH for native");
        require(amount > 0, "Zero deposit");

        _safeTransferFrom(token, msg.sender, address(this), amount);
        _balances[msg.sender][token] += amount;
        emit Deposited(msg.sender, token, amount);
    }

    /**
     * @notice Solver 提取多余流动性
     */
    function withdrawETH(uint256 amount) external {
        require(_ethBalances[msg.sender] >= amount, "Insufficient balance");
        _ethBalances[msg.sender] -= amount;
        emit Withdrawn(msg.sender, address(0), amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "ETH transfer failed");
    }

    function withdrawERC20(address token, uint256 amount) external {
        require(_balances[msg.sender][token] >= amount, "Insufficient balance");
        _balances[msg.sender][token] -= amount;
        emit Withdrawn(msg.sender, token, amount);
        _safeTransfer(token, msg.sender, amount);
    }

    // Source-chain commitment has exactly the OrderBook._deriveRaw field order.
    struct FillTerms {
        uint256 sourceChainId;
        address sourceOrderBook;
        address user;
        uint256 salt;
        address sourceToken;
        uint256 amount;
        uint256 fee;
        uint256 destinationChainId;
        bytes32 recipient;
        uint256 deadline;
    }
    struct Route { address destinationToken; bool enabled; }
    mapping(bytes32 => Route) public routes;
    event RouteBound(uint256 sourceChainId, address sourceOrderBook, address sourceToken, address destinationToken);

    function routeKey(uint256 sourceChainId,address sourceOrderBook,address sourceToken) public pure returns(bytes32) {
        return keccak256(abi.encode(sourceChainId,sourceOrderBook,sourceToken));
    }
    // A configured route cannot be silently reinterpreted for pending orders.
    function bindRoute(uint256 sourceChainId,address sourceOrderBook,address sourceToken,address destinationToken) external onlyOwner {
        require(sourceChainId!=0 && sourceChainId!=block.chainid && sourceOrderBook!=address(0), "Invalid source domain");
        bytes32 key=routeKey(sourceChainId,sourceOrderBook,sourceToken);
        require(!routes[key].enabled, "Route already bound");
        routes[key]=Route(destinationToken,true);
        emit RouteBound(sourceChainId,sourceOrderBook,sourceToken,destinationToken);
    }
    function deriveOrderId(FillTerms calldata t) public pure returns(bytes32) {
        return keccak256(abi.encode(t.sourceChainId,t.sourceOrderBook,t.user,t.salt,t.sourceToken,
            t.amount,t.fee,t.destinationChainId,t.recipient,t.deadline));
    }
    function _validate(bytes32 id,FillTerms calldata t,address token) private view returns(address payable recipient) {
        require(deriveOrderId(t)==id,"Terms do not match orderId");
        require(!filledOrders[id],"Already filled");
        require(t.destinationChainId==block.chainid,"Wrong destination chain");
        require(t.sourceChainId!=block.chainid && t.sourceChainId!=0,"Invalid source chain");
        Route memory route=routes[routeKey(t.sourceChainId,t.sourceOrderBook,t.sourceToken)];
        require(route.enabled && route.destinationToken==token,"Wrong asset route");
        require(t.user!=address(0) && t.amount>0,"Invalid order");
        require(uint256(t.recipient)>0 && uint256(t.recipient)<=type(uint160).max,"Invalid EVM recipient");
        require(block.timestamp<=t.deadline,"Fill deadline elapsed");
        recipient=payable(address(uint160(uint256(t.recipient))));
    }
    function _record(bytes32 id,FillTerms calldata t,address token,bytes32 sourceTxHash) private returns(bytes32 record) {
        filledOrders[id]=true;
        record=keccak256(abi.encodePacked(id,msg.sender,token,t.amount,address(uint160(uint256(t.recipient))),sourceTxHash,block.timestamp,block.chainid));
        emit OrderFilled(id,msg.sender,token,t.amount,address(uint160(uint256(t.recipient))),t.sourceChainId,record);
    }
    function fillCommittedETH(bytes32 id,FillTerms calldata t,bytes32 sourceTxHash) external payable returns(bytes32 record) {
        address payable recipient=_validate(id,t,address(0));
        require(msg.value==t.amount,"Wrong ETH amount");
        record=_record(id,t,address(0),sourceTxHash);
        (bool ok,)=recipient.call{value:msg.value}("");
        require(ok,"ETH transfer to recipient failed");
    }
    function fillCommittedERC20(bytes32 id,FillTerms calldata t,address token,bytes32 sourceTxHash) external returns(bytes32 record) {
        require(token!=address(0),"Use ETH entry");
        address recipient=_validate(id,t,token);
        require(_balances[msg.sender][token]>=t.amount,"Insufficient pool balance");
        _balances[msg.sender][token]-=t.amount;
        record=_record(id,t,token,sourceTxHash);
        _safeTransfer(token,recipient,t.amount);
    }
    function setMinFillAmount(uint256) external pure { revert("Exact committed amount required"); }

    // Fail closed for old integrations. No legacy path may write filledOrders.
    function fillOrderETH(bytes32,address payable,uint256,bytes32) external payable returns(bytes32) { revert("Use committed fill"); }
    function fillOrderERC20(bytes32,address,uint256,address,uint256,bytes32) external pure returns(bytes32) { revert("Use committed fill"); }
    function fillOrderETHUntil(bytes32,address payable,uint256,bytes32,uint256) external payable returns(bytes32) { revert("Use committed fill"); }
    function fillOrderERC20Until(bytes32,address,uint256,address,uint256,bytes32,uint256) external pure returns(bytes32) { revert("Use committed fill"); }

    // ========== Owner ==========

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Zero address");
        owner = newOwner;
    }

    // ========== 查询 ==========

    function getBalance(address solver, address token) external view returns (uint256) {
        if (token == address(0)) {
            return _ethBalances[solver];
        }
        return _balances[solver][token];
    }

    // ========== 内部辅助 ==========

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool success, bytes memory data) = token.call(
            abi.encodeWithSelector(0x23b872dd, from, to, amount)
        );
        require(success && (data.length == 0 || abi.decode(data, (bool))), "ERC20 transferFrom failed");
    }

    function _safeTransfer(address token, address to, uint256 amount) internal {
        (bool success, bytes memory data) = token.call(
            abi.encodeWithSelector(0xa9059cbb, to, amount)
        );
        require(success && (data.length == 0 || abi.decode(data, (bool))), "ERC20 transfer failed");
    }
}
