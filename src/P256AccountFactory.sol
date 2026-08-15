// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {P256Account} from "./P256Account.sol";

contract P256AccountFactory {
    address public immutable implementation;

    event AccountCreated(address indexed account, bytes32 indexed qx, bytes32 indexed qy);

    constructor() {
        implementation = address(new P256Account());
    }

    function createAccount(
        bytes32 qx,
        bytes32 qy,
        bytes32 guardianRoot,
        uint32 threshold,
        uint64 recoveryDelay,
        bytes32 salt
    ) external returns (address account) {
        bytes32 deploySalt = _salt(qx, qy, guardianRoot, threshold, recoveryDelay, salt);
        address predicted = Clones.predictDeterministicAddress(implementation, deploySalt);

        if (predicted.code.length > 0) {
            return predicted;
        }

        account = Clones.cloneDeterministic(implementation, deploySalt);
        P256Account(payable(account)).initialize(qx, qy, guardianRoot, threshold, recoveryDelay);

        emit AccountCreated(account, qx, qy);
    }

    function getAddress(
        bytes32 qx,
        bytes32 qy,
        bytes32 guardianRoot,
        uint32 threshold,
        uint64 recoveryDelay,
        bytes32 salt
    ) external view returns (address) {
        return Clones.predictDeterministicAddress(
            implementation, _salt(qx, qy, guardianRoot, threshold, recoveryDelay, salt)
        );
    }

    function _salt(bytes32 qx, bytes32 qy, bytes32 guardianRoot, uint32 threshold, uint64 recoveryDelay, bytes32 salt)
        private
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(qx, qy, guardianRoot, threshold, recoveryDelay, salt));
    }
}
