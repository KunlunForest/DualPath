// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import "./AccountableVerifier.sol";

contract AccountabilityManager {
    AccountableVerifier public immutable verifier;
    CommitteeRegistry public immutable registry;
    event ConflictProven(bytes32 indexed evidenceId, bytes32 indexed orderId, uint256 intersection);

    constructor(address v) {
        verifier = AccountableVerifier(v);
        registry = verifier.registry();
    }

    /// Accepts two quorum certificates or two individual shares (need=1).
    /// Different block anchors for the same outcome are deliberately not evidence.
    /// @dev Terms travel with each certificate (stateless revision): they are what the
    /// commitment is recomputed from, so evidence cannot be forged from a bare statement.
    function submitEquivocationEvidence(
        CertificateV2.Proof calldata a,
        CertificateV2.Terms calldata ta,
        CertificateV2.Proof calldata b,
        CertificateV2.Terms calldata tb
    ) external {
        require(
            a.statement.epoch == b.statement.epoch && a.statement.orderId == b.statement.orderId,
            "Different signing scope"
        );
        require(CertificateV2.slot(a.statement) == CertificateV2.slot(b.statement), "Different decision slots");
        require(CertificateV2.outcome(a.statement) != CertificateV2.outcome(b.statement), "Compatible statements");
        require(verifier.verifyShares(a, 1, ta) && verifier.verifyShares(b, 1, tb), "Invalid evidence signature");
        uint256 intersection = a.signerBitmap & b.signerBitmap;
        require(intersection != 0, "No equivocating signer");
        bytes32 id = keccak256(
            abi.encode(
                block.chainid,
                address(verifier),
                a.statement.epoch,
                a.statement.orderId,
                CertificateV2.slot(a.statement)
            )
        );
        registry.slash(a.statement.epoch, intersection, id, msg.sender);
        emit ConflictProven(id, a.statement.orderId, intersection);
    }
}
