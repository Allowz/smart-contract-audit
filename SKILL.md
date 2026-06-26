---
name: smart-contract-audit
description: "Audit smart contracts for security vulnerabilities. Use when the user provides Solidity source code or contract addresses and asks for an audit, security review, vulnerability analysis, or safety check. Triggers on: 'audit this contract', 'smart contract security', 'solidity audit', 'is this contract safe', 'vulnerability scan' for contracts, 'security review' of token/DeFi/NFT code, 'check for reentrancy', 'find bugs in my contract'. Works with Solidity and Vyper on EVM chains (Ethereum, BSC, Polygon, Arbitrum, Base, Avalanche, Optimism). Produces a structured audit report with severity-rated findings."
---

# Smart Contract Auditor

Perform a thorough security audit of EVM smart contracts (Solidity/Vyper). Analyze source code for vulnerabilities, logic errors, gas optimizations, and deviations from best practices.

## When to Use

Trigger when the user:
- Provides Solidity/Vyper source code and asks for an audit, security review, or vulnerability check
- Asks "is this contract safe?" or "find bugs in my contract"
- Mentions reentrancy, overflow, access control, or other security concerns
- Wants a review of token, DeFi, NFT, DAO, or bridge contracts
- Asks about specific vulnerability classes in contract code

**Scope:** EVM-compatible chains (Ethereum, BSC, Polygon, Arbitrum, Base, Avalanche, Optimism, Fantom).

## Inputs

1. **Source code** — Solidity/Vyper file(s) or pasted code
2. **Contract address + chain** — For deployed contracts where source is verified on a block explorer (Etherscan, BscScan, etc.)
3. **Contract type** — Token, DeFi protocol, NFT, DAO, bridge, custom
4. **Focus areas** — General audit or specific concerns (reentrancy, access control, etc.)

## Static Analysis Integration (Recommended)

Before the LLM-phase review, run static analysis to surface known vulnerability patterns cheaply. This catches mechanical issues so the LLM can focus on logic and composability risks.

### Slither (recommended, free)
```bash
# Install
pip install slither-analyzer

# Run against source
slither ./contracts/ --filter-paths "node_modules|test|mock" --exclude naming-convention,unused-return,missing-events

# Run against deployed, verified contract
slither 0xContractAddress --etherscan-api-key $ETHERSCAN_API_KEY
```
Pass the Slither output into Phase 2 alongside the source code.

其他 static analyzers (optional, complementary):
- **Slitherin** — Slither + GPT-4 to explain and cross-check findings (pip install slitherin)
- **Mythril** — Symbolic execution (slower, deeper reachability analysis)
- **Aderyn** — Rust-based static analyzer, fast and low-noise

**Note:** Static analysis produces false positives. Never include raw Slither output in the report without LLM triage.

## Workflow

### Phase 1: Code Intake & Context

1. Read all provided source files completely
2. Identify the contract's purpose, architecture, and key components
3. Map all external calls, state variables, and access control patterns
4. Note the Solidity pragma version and imported libraries (OpenZeppelin, etc.)
5. Identify the deployment pattern: standalone, proxy (UUPS/transparent), factory

### Phase 2: Systematic Vulnerability Analysis

Run Slither (or note "static analysis skipped") then work through each vulnerability class methodically. See `references/vulnerability-checklist.md` for the full checklist. If auditing a deployed contract without local source, pull verified source from the block explorer API and confirm compiler settings match.

**2a. Access Control**
- Check all privileged functions have proper modifiers (`onlyOwner`, `onlyRole`, etc.)
- Verify no missing access control on state-changing functions
- Check for `tx.origin` usage (always a vulnerability)
- Verify zero-address checks on critical address parameters
- Check ownership transfer: single-step vs two-step (Ownable2Step is safer)
- Look for functions that should be restricted but aren't

**2b. Reentrancy**
- Identify all external calls (`.call{value:}()`, `.transfer()`, `.send()`)
- Check if state updates happen AFTER external calls (CEI pattern violation)
- Look for cross-function reentrancy (shared state between functions)
- Check if nonReentrant modifier is used where needed
- Pay special attention to: ETH transfers, ERC777 tokens, ERC721 callbacks

**2c. Integer Overflow/Underflow**
- Solidity >=0.8.0 has built-in overflow checks — note if pragma is older
- Check for `unchecked` blocks that bypass overflow protection
- Verify arithmetic in balance calculations, token amounts, and time computations

**2d. Oracle Manipulation**
- Check for spot-price usage from DEX pools (TWAP is safer)
- Verify oracle freshness checks (stale price detection)
- Look for single-source oracle dependencies
- Check for flash loan attack vectors on price-dependent logic

**2e. Flash Loan Vulnerabilities**
- Identify functions that can be exploited within a single transaction
- Check if protocol assumes invariant between transactions
- Look for governance attacks via flash-loaned tokens

**2f. Front-running / MEV**
- Check for sandwich attack vectors on DEX interactions
- Verify commit-reveal schemes where applicable
- Look for transaction ordering dependencies (TOD)
- Check if slippage protection is present on swaps

**2g. Denial of Service**
- Check for unbounded loops (gas griefing)
- Verify no external call failures that block critical functions
- Look for storage patterns that could become too large
- Check if contract can be rendered unusable (e.g., array too large to iterate)

**2h. Logic Errors**
- Verify business logic matches stated intent
- Check for off-by-one errors in time/block calculations
- Look for incorrect comparison operators (`>` vs `>=`)
- Verify fee/tax calculations are correct
- Check rounding direction (favor protocol or user?)

**2i. Token Standards Compliance**
- ERC20: Check `transfer`/`return` value handling, `approve` race condition
- ERC721: Verify `safeTransferFrom` usage, callback handling
- ERC1155: Check batch operation safety
- ERC4626: Verify share/asset calculations

**2l. Upgradeable Contract Vulnerabilities (Expanded)**
- Check for `delegatecall` usage and storage layout compatibility
- Verify proxy initialization is protected (initializer modifier)
- Check for function selector collisions in proxy patterns
- Verify admin functions on proxy contracts can't be hijacked through implementation selfdestruct
- Uninitialized implementation contracts — can someone become admin on the uninitialized implementation alone?
- **Timelock / governance timelock** — privileged operations (fee changes, upgrades) should go through a timelock. Instant changes are a centralization risk.
- **Immutable vs upgradeable tradeoff** — if immutable, verify there's no mechanism to rug (no hidden admin backdoors)

**2m. L2 / Chain-Specific Considerations**
- Identify unnecessary storage reads (cache in memory)
- Check for suboptimal packing of state variables
- Note use of `calldata` vs `memory` for external function params
- Look for repeated computations that could be cached

**2l. Option to Mint (Unauthorized Minting)**
- Find ALL functions that increase token supply: search for `_mint()`, `mint()`, `totalSupply +=`, `totalSupply =`, and direct `_balances[address] +=` writes
- For each mint function, verify:
  - **Access control** — Is the function restricted (`onlyOwner`, `onlyMinter`, `onlyRole`)? If `external` with no modifier, anyone can mint
  - **Deposit verification** — Does the function require a proportional deposit (`transferFrom`, `balanceOf` check) before minting? If not, tokens are printed for free
  - **Supply cap** — Is there a `MAX_SUPPLY` or cap check? Unlimited minting = infinite inflation
  - **Reentrancy protection** — If the mint involves external calls (e.g., `transferFrom`), is there a reentrancy guard? Re-entering during mint can double-count deposits
  - **First-depositor check** — For AMM LP tokens: is `MINIMUM_LIQUIDITY` burned on first mint? Without it, attacker deposits 1 wei, mints 1 LP, then donates huge reserves — now 1 LP token = huge value
  - **Minting window** — Can minting be called after it should be disabled (missing `whenNotPaused`, `mintingFinished`, or epoch checks)?
  - **Amount calculation** — Is the mint amount computed from user input without bounds? Attacker could specify `type(uint256).max`
- Also check for **hidden mint paths**: direct `_balances[addr] += amount`, `totalSupply = totalSupply + x` without calling `_mint`, or assembly `sstore` to balance slots
- Common vulnerable patterns:
  - Public `mint()` with no access control
  - `mint()` that doesn't verify deposit (free tokens)
  - First-depositor attack on AMM pairs (no minimum liquidity lock)
  - Reentrancy into mint via ERC777/ERC721 callback during `transferFrom`
  - Missing supply cap allowing infinite inflation

**2m. L2 / Chain-Specific Considerations**
- Arbitrum/Optimism/Base: `block.timestamp` returns L1 timestamp, not L2 block time — don't assume 12s
- Arbitrum: `L2_BLOCK_NUMBER` vs `L1_BLOCK_NUMBER` have different semantics
- Optimism: sequencer address check — if your contract assumes sequencer is alive, handle downtime
- Any L2: bridge contracts (e.g., `Inbox`, `L1StandardBridge`) — verify message cancellation and delay assumptions
- Polygon PoS: checkpoint delays — finality is ~33 minutes, not instant
- BSC: validator set is small — front-running by validators is realistic
- Cross-chain contracts: verify replay protection and domain separator correctness

**2n. Gas Optimization (informational)**
- Identify unnecessary storage reads (cache in memory)
- Check for suboptimal packing of state variables
- Note use of `calldata` vs `memory` for external function params
- Look for repeated computations that could be cached

### Phase 3: Severity Classification

Rate each finding using the framework in `references/severity-framework.md`:

- **Critical** — Direct fund loss, complete contract takeover
- **High** — Significant fund risk, major logic bypass
- **Medium** — Partial fund risk, degraded security
- **Low** — Minor issues, best practice deviations
- **Informational** — Gas optimizations, style, documentation

### Phase 4: Report Generation

Produce a structured audit report using this exact template:

```
# Smart Contract Audit Report

## Executive Summary
- **Contract:** [name/type]
- **Lines of Code:** [count]
- **Solidity Version:** [pragma]
- **Static Analysis:** [Slither run / skipped — tool + version]
- **Contract Source:** [local files / verified on explorer / ABI-only / deployed, unverified]
- **Overall Risk:** [Critical/High/Medium/Low]
- **Findings:** [X] Critical, [Y] High, [Z] Medium, [W] Low, [V] Info

## Chain & Environment
- **Chain:** [Ethereum / Arbitrum / BSC / Polygon / etc.]
- **Contract Type:** [Token / DeFi / NFT / DAO / Bridge / Custom]
- **Deployment Pattern:** [Standalone / Proxy (UUPS/Transparent) / Factory / Immutable]
- **Key Dependencies:** [OpenZeppelin version, custom libs, external protocols]

## Contract Overview
[Brief description of what the contract does, its architecture, and key components]

## Findings

### [SEVERITY-1] [Finding Title]
- **Category:** [Access Control/Reentrancy/etc.]
- **Location:** ContractName.functionName() (line N)
- **Description:** [What the issue is]
- **Impact:** [What an attacker could do]
- **Proof of Concept:** [If applicable, a brief exploit scenario]
- **Remediation:** [How to fix it]

[Repeat for each finding]

## Clean Tests
- [X] Access control properly enforced on all privileged functions
- [X] No reentrancy vectors found
- [X] Zero-address validation present
- [etc. — list all checks that passed]

## Prioritized Recommendations
- **P0 (Immediate):** [Critical fixes before deployment]
- **P1 (Short-term):** [High/medium fixes]
- **P2 (Long-term):** [Low/info improvements]
- **Formal Verification:** [If TVL > $1M or critical infrastructure — recommend Halmos/Certora for key invariants]

## Verdict
[Overall assessment: safe to deploy / needs fixes / significant risk]
```

## Audit Methodology Notes

### Static Analysis First
1. Run Slither against source or deployed contract address
2. Review Slither findings — triage false positives, flag genuine issues for deeper review
3. Use Slither output to prioritize which Phase 2 classes need the most attention
4. If static analysis was skipped, explicitly state this in the report

### Deployed Contract Audits (Source Not Provided Locally)
When the user provides a contract address instead of source code:
1. Pull verified source from the block explorer API (Etherscan, BscScan, Polygonscan, etc.)
2. Confirm compiler version and optimization settings match deployment
3. If only bytecode is available (source not verified): note the limitation — analyze ABI, storage layout patterns, and known bytecode signatures
4. If the contract is a proxy: pull both proxy AND implementation source
5. Run `cast` or `ethers.decode_call` against recent transactions to understand actual usage patterns
6. Report confidence level: "Full source verified" vs "ABI-only, partial analysis"

### Formal Verification (Optional, for High-Value Contracts)
For contracts protecting >$1M TVL or serving as critical infrastructure, recommend formal tools alongside this audit:
- **Halmos** — Symbolic testing for Solidity (pip install halmos)
- **Certora Prover** — Full formal verification (requires spec writing)
- **Mythril** — Symbolic execution with reachability checking
- **Halmos vs LLM**: Halmos proves properties; LLMs find logic intent mismatches. They complement each other.

### Reading Code Effectively
- Start with the contract interface (public/external functions)
- Trace each privileged function from entry to state changes
- Map all external calls and their order relative to state updates
- Check inherited contracts (don't just audit the main file)
- Pay attention to `internal` and `private` functions — they're attack surface too

### Common Patterns to Flag
- `call{value:...}("")` without reentrancy guard
- `transferOwnership(newOwner)` without two-step pattern
- `block.timestamp` for randomness or critical timing
- `block.number` for time calculations (13s blocks assumed, varies by chain)
- Assembly blocks — read carefully, they bypass Solidity safety
- `selfdestruct` — can force ETH to contracts that don't expect it
- `ecrecover` — malleable signatures, use OpenZeppelin's ECDSA library
- Public or unrestricted `mint()` / `_mint()` — anyone can print tokens
- `mint()` without deposit verification — free token printing
- Missing `MINIMUM_LIQUIDITY` burn on first mint — first-depositor attack on AMM pairs
- Hidden mint paths — direct `_balances[addr] +=` or assembly `sstore` to balance slots bypassing `_mint()`

### False Positives to Avoid
- OpenZeppelin audited contracts — note them as dependencies, don't re-audit
- `address(0)` checks in constructors are correct pattern
- Events in constructors are fine (they emit correctly)
- `onlyOwner` on `renounceOwnership` is intentional design
- Compiler-level overflow protection in Solidity >=0.8.0

## Pitfalls
1. **Don't just pattern-match** — understand the contract's logic before flagging
2. **Context matters** — a missing `nonReentrant` is only a vuln if there's an external call before state update
3. **Check the pragma** — Solidity <0.8.0 needs SafeMath, >=0.8.0 has built-in checks
4. **Don't flag audited libraries** — OpenZeppelin, Solmate, etc. are battle-tested
5. **Proxy patterns** — constructor logic doesn't run in proxy context, check `initialize()`
6. **Cross-chain differences** — `block.timestamp` behavior varies, L2s have different assumptions
7. **Gas isn't always a vuln** — unbounded loops are DoS, but minor gas waste is informational
8. **Static analysis false positives** — Slither flags `unused-return` and `naming-convention` as mediums; these are noise. Always triage tool output through the LLM before including in the report.
9. **Don't trust verified source blindly** — block explorer "verified" labels can match source structurally but hide backdoors via compiler bugs or linker hooks. Cross-check storage layout.

## References
- `references/vulnerability-checklist.md` — Comprehensive vulnerability checklist
- `references/severity-framework.md` — Severity classification framework
- `references/common-patterns.md` — Common vulnerable patterns and their fixes
