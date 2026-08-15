// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Hashes} from "@openzeppelin/contracts/utils/cryptography/Hashes.sol";

// A sorted-pair keccak256 Merkle tree matching OpenZeppelin's MerkleProof verifier.
// Test-only: builds roots and proofs the way a client would.
library MerkleTreeLib {
    function root(bytes32[] memory leaves) internal pure returns (bytes32) {
        require(leaves.length > 0, "empty tree");

        bytes32[] memory level = leaves;
        while (level.length > 1) {
            level = _next(level);
        }
        return level[0];
    }

    function proof(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory) {
        require(index < leaves.length, "index out of range");

        bytes32[] memory path = new bytes32[](_depth(leaves.length));
        bytes32[] memory level = leaves;
        uint256 cursor = index;
        uint256 written = 0;

        while (level.length > 1) {
            uint256 sibling = cursor ^ 1;
            if (sibling < level.length) {
                path[written++] = level[sibling];
            }
            cursor /= 2;
            level = _next(level);
        }

        bytes32[] memory trimmed = new bytes32[](written);
        for (uint256 i = 0; i < written; i++) {
            trimmed[i] = path[i];
        }
        return trimmed;
    }

    function _next(bytes32[] memory level) private pure returns (bytes32[] memory) {
        uint256 length = (level.length + 1) / 2;
        bytes32[] memory parents = new bytes32[](length);

        for (uint256 i = 0; i < length; i++) {
            uint256 left = i * 2;
            uint256 right = left + 1;
            parents[i] = right < level.length ? Hashes.commutativeKeccak256(level[left], level[right]) : level[left];
        }
        return parents;
    }

    function _depth(uint256 leafCount) private pure returns (uint256 depth) {
        uint256 width = 1;
        while (width < leafCount) {
            width *= 2;
            depth++;
        }
    }
}
