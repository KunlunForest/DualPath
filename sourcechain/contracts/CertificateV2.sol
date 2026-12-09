// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

library CertificateV2 {
    uint8 internal constant ASSIGNMENT = 1;
    uint8 internal constant SETTLEMENT = 2;
    uint8 internal constant REFUND = 3;

    /// @notice The order terms, carried by the caller instead of being stored on chain.
    /// @dev 2026-11-23 stateless revision: `OrderBook` no longer keeps an `Order`
    /// record, so the terms travel in the settlement/refund calldata and the
    /// contract only checks `deriveId(terms) == orderId`. `beneficiary` and
    /// `fillRecordHash` are the per-certificate half of the terms: they are part
    /// of the signed statement and therefore cannot be re-pointed after signing.
    /// Field order is ABI-significant (the Go node mirrors it), do not reorder.
    struct Terms {
        address user;
        uint256 salt;
        address token;
        uint256 amount;
        uint256 fee;
        uint256 chain;
        bytes32 recipient;
        uint256 deadline;
        address beneficiary;
        bytes32 fillRecordHash;
    }

    /// @dev `amount` / `recipient` / `chain` are repeated here (in addition to being
    /// folded into `orderCommitment`) so the certified terms are readable off the
    /// certificate itself — audit D8.
    struct Statement {
        uint256 epoch;
        uint8 kind;
        bytes32 orderId;
        bytes32 orderCommitment;
        address beneficiary;
        bytes32 fillRecordHash;
        uint256 sourceBlock;
        bytes32 sourceBlockHash;
        bytes32 sourceTxHash;
        uint256 sourceLogIndex;
        uint256 destinationBlock;
        bytes32 destinationBlockHash;
        bytes32 destinationTxHash;
        uint256 destinationLogIndex;
        uint256 destinationTimestamp;
        uint256 amount;
        bytes32 recipient;
        uint256 chain;
    }

    struct Proof {
        Statement statement;
        uint8 scheme;
        uint256 signerBitmap;
        bytes signature;
    }

    function slot(Statement memory c) internal pure returns (uint8) {
        return c.kind == ASSIGNMENT ? 1 : 2;
    }

    // Checkpoint/receipt relocation alone is not a conflicting economic outcome.
    function outcome(Statement memory c) internal pure returns (bytes32) {
        return keccak256(abi.encode(c.kind, c.orderCommitment, c.beneficiary, c.fillRecordHash));
    }
}
