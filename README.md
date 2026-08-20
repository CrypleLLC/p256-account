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

## The factory needs no EntryPoint stake

**Answered against a live bundler on 2026-08-16, and the answer is no.**

ERC-7562 requires a factory to be staked only when validation touches storage outside the sender's
own. This factory touches none: `implementation` is `immutable`, so it lives in the code rather than
in storage, and `createAccount` writes only the new account's slots through `initialize`. That was
the reasoning; it was a hypothesis until a bundler judged it, because bundlers apply their own
reputation and throttling policies to unstaked factories and those are not part of the spec.

`getDepositInfo(factory)` on EntryPoint v0.8 still returns `staked = false`. Against Pimlico's
public bundler for chain 421614:

| Check | Result |
| --- | --- |
| `eth_estimateUserOperationGas` on a userOp carrying `initCode` for this factory | returns real estimates |
| `eth_sendUserOperation` with the sender holding nothing | `AA21 didn't pay prefund` |
| `eth_sendUserOperation` with the sender prefunded (2026-08-17) | **mined, `success = true`** |

`AA21` was the decisive result while it stood. It is thrown inside `_validatePrepayment`, **after**
`_createSenderIfNeeded` has already run the factory through the EntryPoint and got the expected
sender back. A factory rejected on ERC-7562 or reputation grounds never reaches it, and a factory
returning the wrong address fails earlier with `AA14`. The bundler ran its full validation pipeline
over an `initCode` operation pointing at this unstaked factory and objected only to the missing
prefund.

The prefund was then supplied and the operation mined unchanged, which settles the question by
demonstration rather than by inference — see
[§ Counterfactual deployment through a hosted bundler](#counterfactual-deployment-through-a-hosted-bundler).

**If a bundler ever does reject it,** staking is an `addStake` call on the EntryPoint plus an
unstake delay. It is not a redeploy, and it does not move any account address — the stake lives on
the EntryPoint, not in the CREATE2 salt.

The harness that produced this lives in the Cryple contracts repository rather than here, because
the operation it builds calls `DeadManSwitch.configure()` and this repository has no Cryple
dependency by design.

## Counterfactual deployment through a hosted bundler

**Done on Arbitrum Sepolia, 2026-08-17.** One userOp carrying `initCode` deployed a `P256Account`
clone and executed `DeadManSwitch.configure()` in a single operation, submitted through Pimlico's
public bundler for chain 421614. No relayer of ours, no direct `handleOps`, no `createAccount` call.

| | |
| --- | --- |
| userOpHash | `0x8661e233c84e070c28e05c6c08b36dbcb17c6b398d5c1bb3b22d9dce7b1b3678` |
| Bundle tx | [`0xd601fd42…`](https://sepolia.arbiscan.io/tx/0xd601fd42ddd49fecd09d31eef39473a7028f9e7340bad6925ad1d6e0720fe927) |
| Block | 299125104 |
| Account deployed | `0x69Ba7A3487e1F0cC9f956Da56A08C1431Ff314f5` |
| Paymaster | none — `0x0`, the account paid its own way |
| `actualGasUsed` | 660,006 |
| `actualGasCost` | 79,213,920,120,000 wei (0.0000792 ETH) |

Four things were read back from chain state afterwards, because a bundler accepting an operation is
not the same claim as the operation having done what it was for:

- **The deployed code is the EIP-1167 proxy**, `363d3d373d3d3d363d73…5af43d82803e903d91602b57fd5bf3`,
  with `42c24c4c846ae7f5e935c537866672acd7eaf8c9` spliced into the middle — the Arbiscan-verified
  implementation. 45 bytes. A clone pointing anywhere else would be a different contract wearing the
  right address.
- **`signer()` returns the owner's `qx`**, `0x3ad3861a…90af`, so `initialize` bound the key the
  userOp was signed with rather than leaving the account claimable.
- **`DeadManSwitch.recordOf(account)` reads `(lastCheckIn, 600, 300, 0x0, 0, Active, 0)`** and the
  `Configured` event's indexed owner is the **account**, not the bundler's EOA. This is the
  assertion that matters most: `msg.sender` inside `configure()` is the smart account, so a
  relayer submitting on a user's behalf cannot end up owning the switch.
- **`factory.getAddress(...)` still returns the same address after deployment.** The derivation is
  stable across the deploy, which is what `users.smart_account_address` in the API depends on.

**The recorded pre-flight estimate was wrong about gas and right about cost.** It predicted ~463k
gas and ~0.0000925 ETH; the real operation burned **660,006 gas** — 42% more — but cost **0.0000792
ETH**, less than predicted, because the EntryPoint charges
`min(maxFeePerGas, baseFee + maxPriorityFeePerGas)` and the base fee at execution was 0.02002 gwei
against an assumed ceiling of 0.2. **Do not budget from the cost figure alone.** It is a product of
a cheap moment on a testnet; the gas number is the durable one, and at a 0.2 gwei ceiling the same
operation costs about 0.000132 ETH.

**Prefund is charged against the declared limits, not the used gas.** The EntryPoint required
`(verificationGasLimit + callGasLimit + preVerificationGas) × maxFeePerGas` =
3,300,000 × 0.2 gwei = **0.00066 ETH** in hand before it would begin, against an operation that then
consumed 0.0000792 ETH of it. The unspent 0.00058 ETH stays in the account's EntryPoint **deposit**,
not its balance — withdrawable with `withdrawTo`, and directly usable for later `checkIn()`
operations. A client funding an account for its first operation must size the transfer against the
declared limits or hit `AA21` while holding enough ETH to have paid.

**The account this produced is publicly controllable and must not be reused.** The harness signs
with the well-known scalar `0x4242…42` so that anyone reading this can reproduce the run. It is a
demonstration account on a testnet; end-to-end lifecycle testing needs a key derived the way a real
user's is.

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

Deployed to Arbitrum Sepolia on 2026-08-18 from commit `e3fe716`, compiler `v0.8.30`, optimizer
enabled at 200 runs. Both contracts are verified on Arbiscan.

This is the **EntryPoint v0.8 redeploy**. The account binds its EntryPoint through an `entryPoint()`
override, and that address feeds the implementation's code hash, which feeds the CREATE2 derivation
of every smart-account address — so the v0.9 pair these rows used to name derives a *different*
account for every user. Treat both addresses as frozen: changing either one moves every address ever
quoted to a user, and there is no migration for that, only a re-derivation.

| Contract | Address |
| --- | --- |
| `P256AccountFactory` | [`0xa2Cd247C12f087450f4991c92e6FBc7cE015a527`](https://sepolia.arbiscan.io/address/0xa2Cd247C12f087450f4991c92e6FBc7cE015a527#code) |
| `P256Account` (implementation) | [`0xc667F4D5997a40AeB4D6C0D45059e3Ecb610a9cF`](https://sepolia.arbiscan.io/address/0xc667F4D5997a40AeB4D6C0D45059e3Ecb610a9cF#code) |

The RIP-7212 precompile was probed at deploy time and is present, so signature verification uses it
rather than the Solidity fallback.
