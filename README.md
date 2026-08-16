# P256Account — a P-256 smart account with private social recovery

An ERC-4337 account whose owner is a **secp256r1 (P-256)** public key, with a **social recovery
module whose guardian set stays private until a guardian acts**.

MIT licensed. No application-specific code — this repository is a standalone module.

## Why this exists

The P-256 half of this problem is already solved. OpenZeppelin ships an audited
[`P256`](https://docs.openzeppelin.com/contracts/5.x/api/utils#P256) verifier that uses the
RIP-7212 precompile where it exists and falls back to a Solidity implementation where it does not,
plus `SignerP256`, `WebAuthn` and an ERC-4337 `Account` base. Reimplementing any of that would be
duplicated effort, so this repository **builds on it** rather than replacing it.

What OpenZeppelin does *not* ship, and what this repository contributes, is **social recovery**:
a k-of-n guardian mechanism for rotating an account's signer, in which the guardians are committed
as a Merkle root and never appear on-chain until one of them chooses to act.

## The recovery model

```
leaf         = keccak256( keccak256( abi.encode(guardian, index) ) )
guardianRoot = sorted-pair keccak256 Merkle root over the leaves
```

Only the root is stored. A guardian proves membership with a Merkle proof when they act, so the
guardian set's size is visible but its membership is not — and a guardian who never acts is never
revealed. Leaves are double-hashed to domain-separate them from internal nodes, which is what stops
a second-preimage attack that passes an internal node off as a leaf.

The flow, and the reason for each step:

| Step | Who | Rule |
| --- | --- | --- |
| `proposeRecovery(newSigner, index, proof)` | any guardian | Opens a proposal and counts as the first approval |
| `approveRecovery(index, proof)` | other guardians | Must agree with the open proposal; one approval each |
| — | — | On reaching the threshold, a **timelock** starts |
| `cancelRecovery()` | **the owner only** | Allowed at any moment before execution |
| `executeRecovery(newSigner)` | **anyone** | Only after the timelock elapses |

Three decisions carry the design:

- **The owner can always cancel.** This is the load-bearing invariant: a compromised or coerced
  guardian majority still cannot rotate the signer of a *live* owner, because the owner has the
  whole timelock in which to cancel. Cancelling increments a round counter, so approvals never
  carry over into the next attempt.
- **Execution is permissionless.** If only a privileged relayer could finalise a recovery, that
  relayer's disappearance would strand every account mid-recovery. The contract checks the deadline
  itself, so an early call reverts and the caller pays the gas.
- **Guardians authenticate as `msg.sender`.** No signature relay, so there is no replay surface and
  no nonce protocol to get wrong. A guardian is expected to be an account, and pays for their own
  approval.

The proposal commits to `keccak256(newSigner)` rather than storing the key, so `executeRecovery`
must be handed exactly the signer the guardians approved.

## Contracts

| Contract | Role |
| --- | --- |
| `GuardianRecovery` | Abstract module: guardian commitment, k-of-n approval, timelock, owner cancel |
| `P256Account` | ERC-4337 account: OpenZeppelin `Account` + `ERC7821` execution + P-256 signer + `GuardianRecovery` + ERC-1271 |
| `P256AccountFactory` | CREATE2 clone factory with counterfactual addresses |

`_commitRecovery` is the seam: `GuardianRecovery` knows *when* a rotation is authorised, and the
account decides *what a signer is*. A WebAuthn or multisig account can reuse the module unchanged.

## Signature encoding — the cross-client trap

Signatures are **IEEE P1363**: `r ‖ s`, 64 bytes, exactly what `crypto.subtle.sign` and the noble
curves library emit. ASN.1/DER is rejected rather than coerced.

`P256.verify` **rejects `s > N/2`** to prevent malleability. A client that does not normalise to
low-`s` produces signatures that verify off-chain and fail on-chain, which is a miserable bug to
diagnose. `test_HighSSignatureIsRejected` pins both directions of it.

## Factory addresses commit to the initial configuration

The CREATE2 salt is `keccak256(qx, qy, guardianRoot, threshold, recoveryDelay, salt)`, not just the
public key. If the address committed only to the key, an observer could front-run the first
deployment of a counterfactual account and initialise it with **their own** guardian set at the
address the owner was about to use. Including the whole configuration in the salt makes that
substitution land on a different address, so it cannot be silently swapped.

## Usage

```bash
forge build
forge test
```

```solidity
P256AccountFactory factory = new P256AccountFactory();

address account = factory.createAccount(
    qx, qy,          // P-256 public key coordinates
    guardianRoot,    // bytes32(0) disables recovery
    2,               // threshold
    7 days,          // timelock
    bytes32(0)       // salt
);
```

`getAddress(...)` returns the counterfactual address before deployment.

## Deployment

Network aliases and verification keys are in [`foundry.toml`](foundry.toml); the secrets they expand
are listed in [`.env.example`](.env.example). Copy it to `.env` and fill it in; `forge` loads `.env`
from the repository root automatically.

| Variable | Used by | Notes |
| --- | --- | --- |
| `ARBITRUM_SEPOLIA_RPC_URL` | `--rpc-url arbitrum_sepolia` | Any RIP-7212 chain works; the script reports whether the precompile is present |
| `ARBITRUM_ONE_RPC_URL` | `--rpc-url arbitrum_one` | Production only |
| `ARBISCAN_API_KEY` | `--verify` | An Etherscan V2 key from etherscan.io covers Arbiscan on both chains |
| `DEPLOYER_ACCOUNT` | `--account` | Keystore alias created by `cast wallet import <name> --interactive` |
| `DEPLOYER_PRIVATE_KEY` | `--private-key` | Alternative to the keystore; throwaway testnet keys only |

```bash
forge script script/Deploy.s.sol \
  --rpc-url arbitrum_sepolia \
  --account cryple-deployer \
  --sender 0xYourDeployerAddress \
  --broadcast
```

`--sender` is required, not optional. `vm.startBroadcast()` takes no argument, so it uses whatever
sender forge was given; `--account` supplies a *signer* but not an address, because deriving one
would mean prompting for the keystore password just to run a simulation. Without `--sender` the
script simulates as Foundry's default dummy sender and then aborts with *"You seem to be using
Foundry's default sender"* — before broadcasting anything, so nothing is spent. Pass the keystore
name literally rather than `$DEPLOYER_ACCOUNT`: forge loads `.env` for itself, but your shell does
not, so the variable would expand to an empty string.

`--verify` is omitted deliberately — see below.

**The factory address is a permanent commitment.** The implementation address derives from the
factory's address and nonce, and every counterfactual account address derives from the
implementation — see [Factory addresses commit to the initial
configuration](#factory-addresses-commit-to-the-initial-configuration). Redeploying the factory
moves every user's account address. Record it before doing anything else with it.

### Verify explicitly; `--verify` does not work here

One deploy produces three kinds of contract, and `--verify` covers none of them reliably:

| Contract | Created by | Reachable by `--verify`? |
| --- | --- | --- |
| `P256AccountFactory` | the script's broadcast | In principle yes — **in practice it failed**, see below |
| `P256Account` implementation | `new P256Account()` inside the factory constructor | **No** — never broadcast, so never submitted |
| Account clones | `createAccount`, as EIP-1167 minimal proxies | **No** — resolved from the implementation instead |

On the 2026-08-16 Arbitrum Sepolia deployment, `--verify` reported *"We haven't found any matching
bytecode for the following contracts"* and then *"All (0) contracts were verified!"* — a success
message over an empty set. Post-broadcast verification has to infer which source file produced each
deployed address by matching bytecode against build artifacts, and when that match fails it verifies
nothing while still exiting zero. **Do not treat a clean `forge script` run as evidence that
anything was verified**; query Arbiscan and check.

Verify both contracts explicitly instead. `forge verify-contract` takes the address *and*
`path:ContractName`, so there is nothing to infer and nothing to fail:

```bash
forge verify-contract <factory> src/P256AccountFactory.sol:P256AccountFactory \
  --chain 421614 --watch

forge verify-contract <implementation> src/P256Account.sol:P256Account \
  --chain 421614 --watch
```

Neither needs the deployer key — verification is an HTTPS POST of source code, not a transaction.
`P256Account`'s constructor only calls `_disableInitializers()`, so there are no constructor
arguments to encode. The deploy script prints the second command with the address already filled in.

The implementation is the contract that holds every signature check and every recovery path. It is
what an auditor or a grant reviewer will actually read, and leaving it unverified leaves the factory
pointing at unreadable bytecode.

Confirm the result rather than trusting the CLI, substituting the chain id and address:

```bash
curl -s "https://api.etherscan.io/v2/api?chainid=421614&module=contract\
&action=getsourcecode&address=<address>&apikey=$ARBISCAN_API_KEY"
```

An unverified contract returns an empty `SourceCode` field.

If the address is lost, the factory still knows it:

```bash
cast call <factory> "implementation()(address)" --rpc-url arbitrum_sepolia
```

**Clones need no submission of their own.** Every clone shares one 45-byte EIP-1167 runtime, so the
explorer's bytecode matching resolves them once any one of them is known, and running "Is this a
proxy?" on a clone address attaches the implementation ABI so the account is readable and writable
in the browser. This works only if the implementation is verified first — another reason the second
command is not optional.

## Status

**Unaudited.** Tested with `forge test`, including fuzzing over signature validation. Do not deploy
to a network holding real value without an audit.

Deployed to Arbitrum Sepolia on 2026-08-16 from commit `7850e11`, compiler `v0.8.30`, optimizer
enabled at 200 runs. Both contracts are verified on Arbiscan:

| Contract | Address |
| --- | --- |
| `P256AccountFactory` | [`0x67b0cfF584B13E9275Ffc2cA6EBb2e94546D595b`](https://sepolia.arbiscan.io/address/0x67b0cfF584B13E9275Ffc2cA6EBb2e94546D595b#code) |
| `P256Account` (implementation) | [`0x42C24C4c846Ae7f5e935c537866672Acd7eaF8c9`](https://sepolia.arbiscan.io/address/0x42C24C4c846Ae7f5e935c537866672Acd7eaF8c9#code) |

The RIP-7212 precompile was probed at deploy time and is present, so signature verification uses it
rather than the Solidity fallback.
