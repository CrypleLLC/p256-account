// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {P256Account} from "../src/P256Account.sol";
import {P256AccountFactory} from "../src/P256AccountFactory.sol";
import {P256TestUtils} from "./utils/P256TestUtils.sol";

contract P256SigningTest is Test, P256TestUtils {
    P256AccountFactory internal factory;
    P256Account internal account;

    uint256 internal constant OWNER_KEY = uint256(keccak256("owner"));

    function setUp() public {
        factory = new P256AccountFactory();
        (bytes32 qx, bytes32 qy) = publicKey(OWNER_KEY);
        account = P256Account(payable(factory.createAccount(qx, qy, bytes32(0), 0, 0, bytes32(0))));
    }

    function test_ValidSignatureIsAccepted() public view {
        bytes32 digest = keccak256("hello");
        bytes memory signature = signLowS(OWNER_KEY, digest);
        assertEq(account.isValidSignature(digest, signature), bytes4(0x1626ba7e));
    }

    function test_SignatureFromAnotherKeyIsRejected() public view {
        bytes32 digest = keccak256("hello");
        bytes memory signature = signLowS(uint256(keccak256("impostor")), digest);
        assertEq(account.isValidSignature(digest, signature), bytes4(0xffffffff));
    }

    function test_SignatureOverAnotherDigestIsRejected() public view {
        bytes memory signature = signLowS(OWNER_KEY, keccak256("hello"));
        assertEq(account.isValidSignature(keccak256("goodbye"), signature), bytes4(0xffffffff));
    }

    // The client signs with Web Crypto or noble, which emit IEEE P1363 (r||s, 64 bytes).
    // Anything else must be rejected rather than silently coerced.
    function test_MalformedSignatureLengthIsRejected() public view {
        bytes32 digest = keccak256("hello");
        (bytes32 r, bytes32 s) = vm.signP256(OWNER_KEY, digest);

        assertEq(account.isValidSignature(digest, abi.encodePacked(r)), bytes4(0xffffffff));
        assertEq(account.isValidSignature(digest, abi.encodePacked(r, s, uint8(27))), bytes4(0xffffffff));
        assertEq(account.isValidSignature(digest, ""), bytes4(0xffffffff));
    }

    // P256.verify rejects s > N/2. A client that does not normalise produces signatures
    // that verify off-chain and fail on-chain, the classic cross-client mismatch.
    function test_HighSSignatureIsRejected() public view {
        bytes32 digest = keccak256("hello");
        (bytes32 r, bytes32 s) = vm.signP256(OWNER_KEY, digest);

        bytes32 lowS = s;
        if (uint256(s) > HALF_N) {
            lowS = bytes32(N - uint256(s));
        }
        bytes32 highS = bytes32(N - uint256(lowS));

        assertEq(account.isValidSignature(digest, abi.encodePacked(r, lowS)), bytes4(0x1626ba7e));
        assertEq(account.isValidSignature(digest, abi.encodePacked(r, highS)), bytes4(0xffffffff));
    }

    function testFuzz_ValidSignatureOverAnyDigest(bytes32 digest) public view {
        bytes memory signature = signLowS(OWNER_KEY, digest);
        assertEq(account.isValidSignature(digest, signature), bytes4(0x1626ba7e));
    }
}
