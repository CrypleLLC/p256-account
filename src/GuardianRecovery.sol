// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

abstract contract GuardianRecovery {
    struct Proposal {
        bytes32 signerHash;
        uint64 readyAt;
        uint32 approvals;
    }

    bytes32 private _guardianRoot;
    uint32 private _threshold;
    uint64 private _recoveryDelay;

    uint256 private _round;
    Proposal private _proposal;
    mapping(uint256 round => mapping(address guardian => bool)) private _approved;

    event GuardiansConfigured(bytes32 indexed guardianRoot, uint32 threshold, uint64 recoveryDelay);
    event RecoveryProposed(uint256 indexed round, bytes32 indexed signerHash);
    event RecoveryApproved(uint256 indexed round, uint32 approvals);
    event RecoveryReady(uint256 indexed round, uint64 readyAt);
    event RecoveryCancelled(uint256 indexed round);
    event RecoveryExecuted(uint256 indexed round, bytes32 indexed signerHash);

    error GuardianRecoveryDisabled();
    error InvalidGuardianConfig();
    error NotAGuardian();
    error AlreadyApproved();
    error NoActiveProposal();
    error ProposalMismatch();
    error RecoveryNotReady();
    error RecoveryAlreadyPending();

    function guardianConfig()
        public
        view
        virtual
        returns (bytes32 guardianRoot, uint32 threshold, uint64 recoveryDelay)
    {
        return (_guardianRoot, _threshold, _recoveryDelay);
    }

    function pendingRecovery()
        public
        view
        virtual
        returns (uint256 round, bytes32 signerHash, uint64 readyAt, uint32 approvals)
    {
        Proposal memory current = _proposal;
        return (_round, current.signerHash, current.readyAt, current.approvals);
    }

    function hasApproved(address guardian) public view virtual returns (bool) {
        return _approved[_round][guardian];
    }

    function isGuardian(address guardian, uint256 index, bytes32[] calldata proof) public view virtual returns (bool) {
        bytes32 root = _guardianRoot;
        if (root == bytes32(0)) return false;
        return MerkleProof.verifyCalldata(proof, root, guardianLeaf(guardian, index));
    }

    function guardianLeaf(address guardian, uint256 index) public pure virtual returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(guardian, index))));
    }

    function proposeRecovery(bytes calldata newSigner, uint256 index, bytes32[] calldata proof) external virtual {
        _requireGuardian(msg.sender, index, proof);

        Proposal memory current = _proposal;
        bytes32 signerHash = keccak256(newSigner);

        if (current.signerHash == bytes32(0)) {
            _proposal = Proposal({signerHash: signerHash, readyAt: 0, approvals: 0});
            emit RecoveryProposed(_round, signerHash);
        } else if (current.signerHash != signerHash) {
            revert RecoveryAlreadyPending();
        }

        _approve(msg.sender);
    }

    function approveRecovery(uint256 index, bytes32[] calldata proof) external virtual {
        _requireGuardian(msg.sender, index, proof);
        if (_proposal.signerHash == bytes32(0)) revert NoActiveProposal();
        _approve(msg.sender);
    }

    function executeRecovery(bytes calldata newSigner) external virtual {
        Proposal memory current = _proposal;

        if (current.signerHash == bytes32(0)) revert NoActiveProposal();
        if (current.signerHash != keccak256(newSigner)) revert ProposalMismatch();
        if (current.readyAt == 0 || block.timestamp < current.readyAt) revert RecoveryNotReady();

        uint256 round = _round;
        _clearProposal();
        _commitRecovery(newSigner);

        emit RecoveryExecuted(round, current.signerHash);
    }

    function _configureGuardians(bytes32 guardianRoot, uint32 threshold, uint64 recoveryDelay) internal virtual {
        if (guardianRoot == bytes32(0)) {
            if (threshold != 0) revert InvalidGuardianConfig();
        } else if (threshold == 0) {
            revert InvalidGuardianConfig();
        }

        _guardianRoot = guardianRoot;
        _threshold = threshold;
        _recoveryDelay = recoveryDelay;

        _clearProposal();

        emit GuardiansConfigured(guardianRoot, threshold, recoveryDelay);
    }

    function _cancelRecovery() internal virtual {
        if (_proposal.signerHash == bytes32(0)) revert NoActiveProposal();
        uint256 round = _round;
        _clearProposal();
        emit RecoveryCancelled(round);
    }

    function _commitRecovery(bytes calldata newSigner) internal virtual;

    function _requireGuardian(address guardian, uint256 index, bytes32[] calldata proof) private view {
        bytes32 root = _guardianRoot;
        if (root == bytes32(0)) revert GuardianRecoveryDisabled();
        if (!MerkleProof.verifyCalldata(proof, root, guardianLeaf(guardian, index))) revert NotAGuardian();
    }

    function _approve(address guardian) private {
        uint256 round = _round;
        if (_approved[round][guardian]) revert AlreadyApproved();
        _approved[round][guardian] = true;

        uint32 approvals = _proposal.approvals + 1;
        _proposal.approvals = approvals;
        emit RecoveryApproved(round, approvals);

        if (approvals >= _threshold && _proposal.readyAt == 0) {
            uint64 readyAt = uint64(block.timestamp) + _recoveryDelay;
            _proposal.readyAt = readyAt;
            emit RecoveryReady(round, readyAt);
        }
    }

    function _clearProposal() private {
        if (_proposal.signerHash != bytes32(0)) {
            delete _proposal;
            unchecked {
                ++_round;
            }
        }
    }
}
