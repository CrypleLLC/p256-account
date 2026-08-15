// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

abstract contract P256TestUtils {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 internal constant N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant HALF_N = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    function publicKey(uint256 privateKey) internal pure returns (bytes32 qx, bytes32 qy) {
        (uint256 x, uint256 y) = VM.publicKeyP256(privateKey);
        return (bytes32(x), bytes32(y));
    }

    // Web Crypto and the noble curves library emit low-`s` signatures, and OpenZeppelin's
    // P256.verify requires it. Normalise here so the tests exercise what a real client sends.
    function signLowS(uint256 privateKey, bytes32 digest) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = VM.signP256(privateKey, digest);
        if (uint256(s) > HALF_N) {
            s = bytes32(N - uint256(s));
        }
        return abi.encodePacked(r, s);
    }
}
