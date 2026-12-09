// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice BLS12-381 min-pk / proof-of-possession ciphersuite.
/// RFC 9380 expand_message_xmd(SHA-256) + EIP-2537 maps implement hash_to_G2.
/// Public keys are 128-byte EIP-2537 G1 points, signatures 256-byte G2 points.
/// This research implementation is independently cross-checked against blst;
/// it is not an audited custody library.
library BLS12381 {
    bytes internal constant SIG_DST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    bytes internal constant POP_DST = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    bytes internal constant P =
        hex"1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";
    bytes internal constant NEG_G1 =
        hex"0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb00000000000000000000000000000000114d1d6855d545a8aa7d76c8cf2e21f267816aef1db507c96655b9d5caac42364e6f38ba0ecb751bad54dcd6b939c2ca";

    function callPrecompile(address target, bytes memory input, uint256 length)
        private
        view
        returns (bytes memory out)
    {
        bool ok;
        (ok, out) = target.staticcall(input);
        require(ok && out.length == length, "BLS precompile unavailable/invalid input");
    }

    function nonzero(bytes memory data) internal pure returns (bool) {
        for (uint256 i; i < data.length; ++i) {
            if (data[i] != 0) return true;
        }
        return false;
    }

    function addPublicKeys(bytes memory a, bytes memory b) internal view returns (bytes memory) {
        require(a.length == 128 && b.length == 128, "Bad public key length");
        return callPrecompile(address(0x0b), bytes.concat(a, b), 128);
    }

    function reduce(bytes32 a, bytes32 b) private view returns (bytes memory) {
        // (64-byte value)^1 mod p. Output is a canonical 64-byte EIP field element.
        return callPrecompile(
            address(5), abi.encodePacked(uint256(64), uint256(1), uint256(64), a, b, bytes1(0x01), bytes16(0), P), 64
        );
    }

    function hashToG2(bytes memory message, bytes memory dst) internal view returns (bytes memory) {
        require(dst.length <= 255, "DST too long");
        bytes memory dp = bytes.concat(dst, bytes1(uint8(dst.length)));
        bytes32 b0 = sha256(bytes.concat(new bytes(64), message, hex"010000", dp)); // len_in_bytes=256, separator=0
        bytes32 previous = sha256(bytes.concat(b0, hex"01", dp));
        bytes32[8] memory blocks;
        blocks[0] = previous;
        for (uint256 i = 1; i < 8; ++i) {
            previous = sha256(bytes.concat(b0 ^ previous, bytes1(uint8(i + 1)), dp));
            blocks[i] = previous;
        }
        bytes memory q0 =
            callPrecompile(address(0x11), bytes.concat(reduce(blocks[0], blocks[1]), reduce(blocks[2], blocks[3])), 256);
        bytes memory q1 =
            callPrecompile(address(0x11), bytes.concat(reduce(blocks[4], blocks[5]), reduce(blocks[6], blocks[7])), 256);
        return callPrecompile(address(0x0d), bytes.concat(q0, q1), 256);
    }

    function verify(bytes memory publicKey, bytes memory message, bytes memory signature, bool possession)
        internal
        view
        returns (bool)
    {
        if (publicKey.length != 128 || signature.length != 256 || !nonzero(publicKey) || !nonzero(signature)) {
            return false;
        }
        bytes memory h = hashToG2(message, possession ? POP_DST : SIG_DST);
        bytes memory out = callPrecompile(address(0x0f), bytes.concat(publicKey, h, NEG_G1, signature), 32);
        return abi.decode(out, (uint256)) == 1;
    }

    // Standard compressed G1 encoding used as the PoP message. Pairing validation
    // checks canonical coordinates and subgroup membership before acceptance.
    function compressPublicKey(bytes memory key) internal pure returns (bytes memory out) {
        require(key.length == 128, "Bad public key length");
        out = new bytes(48);
        for (uint256 i; i < 48; ++i) {
            out[i] = key[i + 16];
        }
        bytes memory half =
            hex"0d0088f51cbff34d258dd3db21a5d66bb23ba5c279c2895fb39869507b587b120f55ffff58a9ffffdcff7fffffffd555";
        bool larger;
        for (uint256 i; i < 48; ++i) {
            if (key[80 + i] != half[i]) {
                larger = uint8(key[80 + i]) > uint8(half[i]);
                break;
            }
        }
        out[0] = bytes1(uint8(out[0]) | 0x80 | (larger ? 0x20 : 0));
    }
}
