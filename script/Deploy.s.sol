// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {console} from "forge-std/console.sol";
import {P256AccountFactory} from "../src/P256AccountFactory.sol";

// Deploys the account factory. The factory deploys the account implementation
// in its own constructor, so one broadcast yields both addresses.
//
// Environment: see .env.example. The rpc-url is the alias declared in
// foundry.toml, which resolves ARBITRUM_SEPOLIA_RPC_URL and carries the
// Arbiscan key and chain id that --verify needs.
//
//   forge script script/Deploy.s.sol \
//     --rpc-url arbitrum_sepolia \
//     --account $DEPLOYER_ACCOUNT \
//     --broadcast --verify
//
// --verify submits the factory only. The implementation is created inside the
// factory constructor, so it needs its own forge verify-contract afterwards --
// the script prints the exact command, with the address already filled in.
contract Deploy is Script {
    // The RIP-7212 secp256r1 precompile. Present on Arbitrum (ArbOS 30+) and a
    // growing set of L2s; absent elsewhere, where the verifier falls back to the
    // Solidity implementation at a much higher gas cost.
    address internal constant RIP7212_PRECOMPILE = address(0x100);

    function run() external returns (P256AccountFactory factory) {
        vm.startBroadcast();
        factory = new P256AccountFactory();
        vm.stopBroadcast();

        console.log("chain id           ", block.chainid);
        console.log("P256AccountFactory ", address(factory));
        console.log("P256Account impl   ", factory.implementation());
        console.log("");

        if (_hasPrecompile()) {
            console.log("RIP-7212 precompile: PRESENT (signature verification is cheap)");
        } else {
            console.log("RIP-7212 precompile: ABSENT - falling back to the Solidity verifier.");
            console.log("Expect roughly two orders of magnitude more gas per signature check.");
        }

        _printImplementationVerification(factory.implementation());
    }

    // --verify covers only what this script broadcasts, which is the factory.
    // The implementation is created inside the factory constructor and is the
    // contract every account delegates to, so it must be submitted separately
    // or it stays unverified forever.
    function _printImplementationVerification(address implementation) internal view {
        console.log("");
        console.log("The implementation is NOT covered by --verify. Submit it with:");
        console.log("");
        console.log(
            string.concat(
                "  forge verify-contract ", vm.toString(implementation), " src/P256Account.sol:P256Account \\"
            )
        );
        console.log(string.concat("    --chain ", vm.toString(block.chainid), " --watch"));
        console.log("");
        console.log("It takes no constructor arguments. Record both addresses in the deployment record.");
    }

    // Probes with a known-valid signature: the precompile returns 32 bytes, an
    // empty account returns nothing.
    function _hasPrecompile() internal view returns (bool) {
        (bool ok, bytes memory out) = RIP7212_PRECOMPILE.staticcall(
            abi.encode(
                bytes32(0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023),
                bytes32(uint256(5)),
                bytes32(uint256(1)),
                bytes32(0xa71af64de5126a4a4e02b7922d66ce9415ce88a4c9d25514d91082c8725ac957),
                bytes32(0x5d47723c8fbe580bb369fec9c2665d8e30a435b9932645482e7c9f11e872296b)
            )
        );
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }
}
