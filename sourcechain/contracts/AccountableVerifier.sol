// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import "./CommitteeRegistry.sol";
import "./CertificateV2.sol";

/// @notice Committee attestation, not a destination-chain light client.
/// policyHash identifies immutable operator finality rules. Signers must check
/// canonical receipts and both chains' configured finality before signing.
///
/// 2026-11-23 stateless revision: this contract keeps NO per-order state and does
/// NOT read the order terms from OrderBook. The caller supplies the terms, and the
/// only thing that binds them to a real order is `OrderBook.deriveId(t) == orderId`.
/// What remains here is the committee epoch accounting (`openOrder`/`closeOrder`,
/// so a retired epoch keeps its liability lock) plus certificate verification.
///
/// The digest is over the certificate statement, which now carries the terms
/// (`amount`, `recipient`, `chain`) explicitly in addition to the commitment hash.
/// Being explicit means an auditor can read the certified terms off the certificate
/// itself and the terms cannot be swapped for a different order's commitment.
contract AccountableVerifier {
    struct Route {
        address vault;
        address token;
    }

    CommitteeRegistry public immutable registry;
    address public immutable governance;
    address public orderBook;
    mapping(uint256 => mapping(address => Route)) public routes;
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant STATEMENT_TYPEHASH =
        keccak256("DualPathCertificateV2(bytes32 contextHash,bytes32 statementHash)");
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    constructor(address committee) {
        registry = CommitteeRegistry(committee);
        governance = msg.sender;
    }

    function protocolVersion() external pure returns (uint256) {
        return 2;
    }

    function bindOrderBook(address book) external {
        require(msg.sender == governance && orderBook == address(0) && book != address(0), "Already bound/unauthorized");
        orderBook = book;
    }

    /// @dev A route is write-once: the commitment and the digest depend on it, so mutating it
    /// would invalidate every in-flight order and could freeze the epoch liability counter.
    /// Migration = deploy a new verifier + new epoch (V2 already requires redeployment).
    function setRoute(uint256 chain, address sourceToken, address vault, address destinationToken) external {
        require(msg.sender == governance && chain != block.chainid && vault != address(0), "Invalid route");
        require(routes[chain][sourceToken].vault == address(0), "Route is immutable");
        routes[chain][sourceToken] = Route(vault, destinationToken);
    }

    /// @notice Opens the liability lock of the current epoch for one new order.
    /// @dev No per-order slot is written: the epoch is published in OrderLocked and
    /// re-declared by the certificate, so settlement always closes the same epoch.
    function registerOrder(address token, uint256 chain) external returns (uint256 epoch) {
        require(msg.sender == orderBook, "Only order book");
        require(routes[chain][token].vault != address(0), "Unconfigured route");
        epoch = registry.currentEpoch();
        require(epoch != 0, "No committee epoch");
        registry.openOrder(epoch);
    }

    /// @dev Called by OrderBook after the certificate has been accepted. `epoch` is
    /// returned by {verifySettlement}/{verifyRefund}, i.e. it is the certified epoch.
    function closeOrder(uint256 epoch) external {
        require(msg.sender == orderBook, "Only order book");
        registry.closeOrder(epoch);
    }

    function _route(CertificateV2.Terms calldata t) private view returns (Route memory) {
        return routes[t.chain][t.token];
    }

    function commitmentOf(bytes32 id, CertificateV2.Terms calldata t) public view returns (bytes32) {
        Route memory r = _route(t);
        return keccak256(
            abi.encode(
                block.chainid, orderBook, id, t.user, t.token, t.amount, t.fee, t.chain, r.vault, r.token, t.recipient,
                t.deadline
            )
        );
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("DualPath"), keccak256("2"), block.chainid, address(this))
        );
    }

    function certificateDigest(CertificateV2.Statement memory c, CertificateV2.Terms calldata t)
        public
        view
        returns (bytes32)
    {
        return _digest(c, t);
    }

    function _digest(CertificateV2.Statement memory c, CertificateV2.Terms calldata t) private view returns (bytes32) {
        (, bytes32 policy,,) = _epochHead(c.epoch);
        Route memory r = _route(t);
        bytes32 contextHash = keccak256(abi.encode(orderBook, policy, t.chain, r.vault, r.token));
        return keccak256(
            abi.encodePacked(
                hex"1901",
                domainSeparator(),
                keccak256(abi.encode(STATEMENT_TYPEHASH, contextHash, keccak256(abi.encode(c))))
            )
        );
    }

    /// @dev n, policy, q, f of an epoch; reverts for an unknown epoch so a certificate
    /// can never be checked against an epoch that has no registered members.
    function _epochHead(uint256 id) private view returns (uint256 n, bytes32 policy, uint256 q, uint256 f) {
        (n, q, f, policy,,) = registry.epoch(id);
        require(n > 0, "Unknown epoch");
    }

    function verifyShares(CertificateV2.Proof memory proof, uint256 need, CertificateV2.Terms calldata t)
        public
        view
        returns (bool)
    {
        return _verifyShares(proof, need, t);
    }

    function _verifyShares(CertificateV2.Proof memory proof, uint256 need, CertificateV2.Terms calldata t)
        private
        view
        returns (bool)
    {
        CertificateV2.Statement memory c = proof.statement;
        if (c.kind < 1 || c.kind > 3) return false;
        if (c.orderCommitment != commitmentOf(c.orderId, t)) return false;
        (uint256 n,,,,,) = registry.epoch(c.epoch);
        // A certificate over an epoch that never existed is simply invalid, not an
        // error: verifyShares is also used to validate slashing evidence.
        if (n == 0) return false;
        uint256 bitmap = proof.signerBitmap;
        if (bitmap == 0 || (n < 256 && bitmap >> n != 0)) return false;
        bytes memory aggregate = new bytes(128);
        uint256 count;
        bytes32 digest = _digest(c, t);
        uint256 offset;
        for (uint256 i; i < n; ++i) {
            if (bitmap & (uint256(1) << i) == 0) continue;
            if (proof.scheme == 1) {
                // BLS needs the member's public key to aggregate it for the pairing check.
                (address who, bytes memory pk) = registry.member(c.epoch, i);
                if (who == c.beneficiary) return false;
                aggregate = BLS12381.addPublicKeys(aggregate, pk);
            } else if (proof.scheme == 0) {
                // ECDSA never needs the 128-byte public key. Recover the address, then
                // confirm it sits at bitmap index i via the packed member index mapping
                // (one cold SLOAD instead of array+bytes reads).
                if (offset + 65 > proof.signature.length) return false;
                bytes32 r;
                bytes32 s;
                uint8 v;
                bytes memory sig = proof.signature;
                assembly ("memory-safe") {
                    r := mload(add(add(sig, 32), offset))
                    s := mload(add(add(sig, 64), offset))
                    v := byte(0, mload(add(add(sig, 96), offset)))
                }
                if (v < 27) v += 27;
                if (uint256(s) > HALF_N || s == 0 || (v != 27 && v != 28)) return false;
                address signer = ecrecover(digest, v, r, s);
                if (signer == address(0)) return false;
                // Abstention applies to every kind: a beneficiary may never count its own vote.
                if (signer == c.beneficiary) return false;
                uint256 memberIndex = registry.indexPlusOne(c.epoch, signer);
                if (memberIndex != i + 1) return false; // unknown member, or signature out of bitmap order
                offset += 65;
            } else {
                return false;
            }
            ++count;
        }
        if (count < need) return false;
        if (proof.scheme == 0) return offset == proof.signature.length;
        return BLS12381.verify(aggregate, abi.encodePacked(digest), proof.signature, false);
    }

    function _decode(bytes calldata encoded, uint8 kind, bytes32 id, address who)
        private
        pure
        returns (CertificateV2.Proof memory p)
    {
        p = abi.decode(encoded, (CertificateV2.Proof));
        require(
            p.statement.orderId == id && p.statement.kind == kind && p.statement.beneficiary == who,
            "Certificate context mismatch"
        );
    }

    /// @notice SETTLEMENT certificate check for stateless settlement.
    /// @dev V2 has no on-chain election, so settlement requires the *raised* quorum
    /// `q + 1`: the committee, not the contract, must assert that the beneficiary it
    /// pays is the one that ought to be paid.
    /// @return epoch the certified epoch, so OrderBook closes the matching liability lock.
    function verifySettlement(bytes32 id, CertificateV2.Terms calldata t, bytes calldata encoded)
        external
        view
        returns (uint256 epoch)
    {
        CertificateV2.Proof memory p = _decode(encoded, CertificateV2.SETTLEMENT, id, t.beneficiary);
        CertificateV2.Statement memory c = p.statement;
        (uint256 n,, uint256 q,) = _epochHead(c.epoch);
        require(c.amount == t.amount && c.recipient == t.recipient && c.chain == t.chain, "Terms mismatch");
        require(
            t.beneficiary != address(0) && t.fillRecordHash != bytes32(0) && c.fillRecordHash == t.fillRecordHash,
            "Fill record mismatch"
        );
        require(
            c.sourceBlockHash != bytes32(0) && c.sourceTxHash != bytes32(0) && c.destinationBlockHash != bytes32(0)
                && c.destinationTxHash != bytes32(0),
            "Missing chain anchor"
        );
        require(c.destinationTimestamp <= t.deadline, "Fill after deadline");
        require(q < n, "Raised quorum unavailable");
        require(_verifyShares(p, q + 1, t), "Invalid committee certificate");
        return c.epoch;
    }

    /// @notice REFUND (certified no-fill) certificate check.
    function verifyRefund(bytes32 id, CertificateV2.Terms calldata t, bytes calldata encoded)
        external
        view
        returns (uint256 epoch)
    {
        CertificateV2.Proof memory p = _decode(encoded, CertificateV2.REFUND, id, t.user);
        CertificateV2.Statement memory c = p.statement;
        (,, uint256 q,) = _epochHead(c.epoch);
        require(c.amount == t.amount && c.recipient == t.recipient && c.chain == t.chain, "Terms mismatch");
        require(
            c.fillRecordHash == bytes32(0) && c.destinationTxHash == bytes32(0) && c.sourceBlockHash != bytes32(0)
                && c.sourceTxHash != bytes32(0) && c.destinationBlockHash != bytes32(0),
            "Refund evidence malformed"
        );
        require(c.destinationTimestamp > t.deadline, "Refund cutoff before deadline");
        require(_verifyShares(p, q, t), "Invalid committee certificate");
        return c.epoch;
    }

    function threshold() external view returns (uint256 q) {
        (, q,,,,) = registry.epoch(registry.currentEpoch());
    }

    function highThreshold() external view returns (uint256 q) {
        (uint256 n, uint256 base,,,,) = registry.epoch(registry.currentEpoch());
        q = base + 1;
        require(q <= n, "High quorum unavailable");
    }

    function getValidatorCount() external view returns (uint256 n) {
        (n,,,,,) = registry.epoch(registry.currentEpoch());
    }
}
