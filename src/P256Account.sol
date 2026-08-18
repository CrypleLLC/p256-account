// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Account} from "@openzeppelin/contracts/account/Account.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IEntryPoint} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {GuardianRecovery} from "./GuardianRecovery.sol";

contract P256Account is Initializable, Account, ERC7821, GuardianRecovery, IERC1271 {
    bytes32 private _qx;
    bytes32 private _qy;

    event SignerChanged(bytes32 indexed qx, bytes32 indexed qy);

    error InvalidPublicKey(bytes32 qx, bytes32 qy);
    error InvalidSignerEncoding();

    constructor() {
        _disableInitializers();
    }

    function initialize(bytes32 qx, bytes32 qy, bytes32 guardianRoot, uint32 threshold, uint64 recoveryDelay)
        external
        initializer
    {
        _setSigner(qx, qy);
        _configureGuardians(guardianRoot, threshold, recoveryDelay);
    }

    function entryPoint() public view virtual override returns (IEntryPoint) {
        return ERC4337Utils.ENTRYPOINT_V08;
    }

    function signer() public view virtual returns (bytes32 qx, bytes32 qy) {
        return (_qx, _qy);
    }

    function configureGuardians(bytes32 guardianRoot, uint32 threshold, uint64 recoveryDelay)
        external
        virtual
        onlyEntryPointOrSelf
    {
        _configureGuardians(guardianRoot, threshold, recoveryDelay);
    }

    function cancelRecovery() external virtual onlyEntryPointOrSelf {
        _cancelRecovery();
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view virtual returns (bytes4) {
        return _rawSignatureValidation(hash, signature) ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    function _setSigner(bytes32 qx, bytes32 qy) internal virtual {
        if (!P256.isValidPublicKey(qx, qy)) revert InvalidPublicKey(qx, qy);
        _qx = qx;
        _qy = qy;
        emit SignerChanged(qx, qy);
    }

    function _commitRecovery(bytes calldata newSigner) internal virtual override {
        if (newSigner.length != 0x40) revert InvalidSignerEncoding();
        _setSigner(bytes32(newSigner[0x00:0x20]), bytes32(newSigner[0x20:0x40]));
    }

    function _rawSignatureValidation(bytes32 hash, bytes calldata signature)
        internal
        view
        virtual
        override
        returns (bool)
    {
        if (signature.length != 0x40) return false;
        return P256.verify(hash, bytes32(signature[0x00:0x20]), bytes32(signature[0x20:0x40]), _qx, _qy);
    }

    function _erc7821AuthorizedExecutor(address caller, bytes32 mode, bytes calldata executionData)
        internal
        view
        virtual
        override
        returns (bool)
    {
        return caller == address(entryPoint()) || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }
}
