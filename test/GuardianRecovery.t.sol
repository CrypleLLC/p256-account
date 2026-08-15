// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {P256Account} from "../src/P256Account.sol";
import {P256AccountFactory} from "../src/P256AccountFactory.sol";
import {GuardianRecovery} from "../src/GuardianRecovery.sol";
import {P256TestUtils} from "./utils/P256TestUtils.sol";
import {MerkleTreeLib} from "./utils/MerkleTreeLib.sol";

contract GuardianRecoveryTest is Test, P256TestUtils {
    using MerkleTreeLib for bytes32[];

    P256AccountFactory internal factory;
    P256Account internal account;

    uint256 internal constant OWNER_KEY = uint256(keccak256("owner"));
    uint256 internal constant NEW_OWNER_KEY = uint256(keccak256("new-owner"));

    uint32 internal constant THRESHOLD = 2;
    uint64 internal constant DELAY = 7 days;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal carol = makeAddr("carol");
    address internal mallory = makeAddr("mallory");

    address[] internal guardians;
    bytes32[] internal leaves;
    bytes32 internal root;

    bytes internal newSigner;

    function setUp() public {
        guardians = [alice, bob, carol];

        leaves = new bytes32[](guardians.length);
        for (uint256 i = 0; i < guardians.length; i++) {
            leaves[i] = keccak256(bytes.concat(keccak256(abi.encode(guardians[i], i))));
        }
        root = leaves.root();

        factory = new P256AccountFactory();
        (bytes32 qx, bytes32 qy) = publicKey(OWNER_KEY);
        account = P256Account(payable(factory.createAccount(qx, qy, root, THRESHOLD, DELAY, bytes32(0))));

        (bytes32 nx, bytes32 ny) = publicKey(NEW_OWNER_KEY);
        newSigner = abi.encodePacked(nx, ny);
    }

    function proofFor(uint256 index) internal view returns (bytes32[] memory) {
        return leaves.proof(index);
    }

    function test_GuardianSetIsCommittedButNotRevealed() public view {
        (bytes32 storedRoot, uint32 threshold, uint64 delay) = account.guardianConfig();
        assertEq(storedRoot, root);
        assertEq(threshold, THRESHOLD);
        assertEq(delay, DELAY);

        assertTrue(account.isGuardian(alice, 0, proofFor(0)));
        assertTrue(account.isGuardian(bob, 1, proofFor(1)));
        assertFalse(account.isGuardian(mallory, 0, proofFor(0)));
    }

    function test_ThresholdOfGuardiansRotatesTheSignerAfterTheDelay() public {
        vm.prank(alice);
        account.proposeRecovery(newSigner, 0, proofFor(0));

        vm.prank(bob);
        account.approveRecovery(1, proofFor(1));

        (,, uint64 readyAt, uint32 approvals) = account.pendingRecovery();
        assertEq(approvals, 2);
        assertEq(readyAt, uint64(block.timestamp) + DELAY);

        vm.warp(readyAt);
        account.executeRecovery(newSigner);

        (bytes32 qx, bytes32 qy) = account.signer();
        (bytes32 nx, bytes32 ny) = publicKey(NEW_OWNER_KEY);
        assertEq(qx, nx);
        assertEq(qy, ny);

        bytes32 digest = keccak256("post-recovery");
        assertEq(account.isValidSignature(digest, signLowS(NEW_OWNER_KEY, digest)), bytes4(0x1626ba7e));
        assertEq(account.isValidSignature(digest, signLowS(OWNER_KEY, digest)), bytes4(0xffffffff));
    }

    function test_BelowThresholdNeverBecomesReady() public {
        vm.prank(alice);
        account.proposeRecovery(newSigner, 0, proofFor(0));

        (,, uint64 readyAt, uint32 approvals) = account.pendingRecovery();
        assertEq(approvals, 1);
        assertEq(readyAt, 0);

        vm.warp(block.timestamp + 3650 days);
        vm.expectRevert(GuardianRecovery.RecoveryNotReady.selector);
        account.executeRecovery(newSigner);
    }

    function test_ExecutionBeforeTheDelayElapsesReverts() public {
        _reachThreshold();

        (,, uint64 readyAt,) = account.pendingRecovery();
        vm.warp(readyAt - 1);

        vm.expectRevert(GuardianRecovery.RecoveryNotReady.selector);
        account.executeRecovery(newSigner);
    }

    // The load-bearing invariant: a live owner can always stop a recovery.
    function test_OwnerCancelsRecoveryAndApprovalsDoNotCarryOver() public {
        _reachThreshold();

        vm.prank(address(account));
        account.cancelRecovery();

        (uint256 round, bytes32 signerHash, uint64 readyAt, uint32 approvals) = account.pendingRecovery();
        assertEq(round, 1);
        assertEq(signerHash, bytes32(0));
        assertEq(readyAt, 0);
        assertEq(approvals, 0);
        assertFalse(account.hasApproved(alice));

        vm.warp(block.timestamp + 3650 days);
        vm.expectRevert(GuardianRecovery.NoActiveProposal.selector);
        account.executeRecovery(newSigner);

        // The same guardians must start over, and the clock restarts with them.
        vm.prank(alice);
        account.proposeRecovery(newSigner, 0, proofFor(0));
        vm.prank(bob);
        account.approveRecovery(1, proofFor(1));

        (,, uint64 restarted,) = account.pendingRecovery();
        assertEq(restarted, uint64(block.timestamp) + DELAY);
    }

    function test_OnlyTheOwnerMayCancel() public {
        _reachThreshold();

        vm.prank(alice);
        vm.expectRevert();
        account.cancelRecovery();

        vm.prank(mallory);
        vm.expectRevert();
        account.cancelRecovery();
    }

    function test_NonGuardianCannotProposeOrApprove() public {
        vm.prank(mallory);
        vm.expectRevert(GuardianRecovery.NotAGuardian.selector);
        account.proposeRecovery(newSigner, 0, proofFor(0));

        vm.prank(alice);
        account.proposeRecovery(newSigner, 0, proofFor(0));

        vm.prank(mallory);
        vm.expectRevert(GuardianRecovery.NotAGuardian.selector);
        account.approveRecovery(1, proofFor(1));
    }

    // A guardian cannot reach the threshold alone by approving repeatedly.
    function test_GuardianCannotApproveTwice() public {
        vm.prank(alice);
        account.proposeRecovery(newSigner, 0, proofFor(0));

        vm.prank(alice);
        vm.expectRevert(GuardianRecovery.AlreadyApproved.selector);
        account.approveRecovery(0, proofFor(0));
    }

    // A guardian cannot swap the target signer under an already-approved proposal.
    function test_CompetingProposalIsRejected() public {
        vm.prank(alice);
        account.proposeRecovery(newSigner, 0, proofFor(0));

        (bytes32 mx, bytes32 my) = publicKey(uint256(keccak256("mallory-key")));

        vm.prank(bob);
        vm.expectRevert(GuardianRecovery.RecoveryAlreadyPending.selector);
        account.proposeRecovery(abi.encodePacked(mx, my), 1, proofFor(1));
    }

    function test_ExecutingADifferentSignerThanApprovedReverts() public {
        _reachThreshold();
        (,, uint64 readyAt,) = account.pendingRecovery();
        vm.warp(readyAt);

        (bytes32 mx, bytes32 my) = publicKey(uint256(keccak256("mallory-key")));

        vm.expectRevert(GuardianRecovery.ProposalMismatch.selector);
        account.executeRecovery(abi.encodePacked(mx, my));
    }

    function test_ReconfiguringGuardiansClearsAPendingRecovery() public {
        _reachThreshold();

        vm.prank(address(account));
        account.configureGuardians(root, 3, DELAY);

        (, bytes32 signerHash,,) = account.pendingRecovery();
        assertEq(signerHash, bytes32(0));
    }

    function test_RecoveryIsDisabledWithoutAGuardianSet() public {
        (bytes32 qx, bytes32 qy) = publicKey(OWNER_KEY);
        P256Account solo = P256Account(payable(factory.createAccount(qx, qy, bytes32(0), 0, 0, bytes32(uint256(1)))));

        vm.prank(alice);
        vm.expectRevert(GuardianRecovery.GuardianRecoveryDisabled.selector);
        solo.proposeRecovery(newSigner, 0, proofFor(0));
    }

    function test_RecoveryCannotInstallAnInvalidPublicKey() public {
        bytes memory garbage = abi.encodePacked(bytes32(uint256(1)), bytes32(uint256(1)));

        vm.prank(alice);
        account.proposeRecovery(garbage, 0, proofFor(0));
        vm.prank(bob);
        account.approveRecovery(1, proofFor(1));

        (,, uint64 readyAt,) = account.pendingRecovery();
        vm.warp(readyAt);

        vm.expectRevert(
            abi.encodeWithSelector(P256Account.InvalidPublicKey.selector, bytes32(uint256(1)), bytes32(uint256(1)))
        );
        account.executeRecovery(garbage);
    }

    function _reachThreshold() private {
        vm.prank(alice);
        account.proposeRecovery(newSigner, 0, proofFor(0));
        vm.prank(bob);
        account.approveRecovery(1, proofFor(1));
    }
}
