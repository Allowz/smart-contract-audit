# Severity Classification Framework

Use this framework to classify findings during Phase 3 of the audit.

## Critical — Immediate Fund Loss or Complete Compromise

**Definition:** An attacker can directly steal funds, permanently lock funds, or take full control of the contract with minimal effort.

**Examples:**
- Reentrancy draining all ETH/tokens
- Missing access control on `withdraw()` or `mint()`
- Unrestricted `selfdestruct` callable by anyone
- Proxy implementation can be destroyed by non-admin
- Unchecked `delegatecall` to arbitrary contract

**Impact:** Total loss of contract funds or complete contract takeover.

**Action:** Must be fixed before deployment. Do not deploy with unresolved critical findings.

## High — Significant Fund Risk or Major Logic Bypass

**Definition:** An attacker can cause significant financial loss or bypass core protocol logic under realistic conditions.

**Examples:**
- Oracle manipulation via flash loan
- Front-running causing significant slippage
- Integer overflow in balance calculation
- Single-step ownership transfer to wrong address
- Storage collision in proxy upgrade
- Forced ETH via `selfdestruct` breaking balance assumptions

**Impact:** Partial to significant fund loss, or major protocol functionality compromised.

**Action:** Must be fixed before deployment. Can be mitigated with timelock or monitoring in emergency.

## Medium — Partial Fund Risk or Degraded Security

**Definition:** An attacker can cause limited financial loss or degrade the security posture of the contract.

**Examples:**
- DoS via unbounded loop (gas griefing)
- Missing slippage protection on swaps
- Timestamp manipulation affecting non-critical logic
- ERC20 approve race condition
- Missing zero-address check on non-critical function
- Renouncing ownership permanently locks admin (if not documented)

**Impact:** Limited fund loss, degraded user experience, or reduced security guarantees.

**Action:** Should be fixed before or shortly after deployment. Consider timelock for fixes.

## Low — Minor Issues or Best Practice Deviations

**Definition:** Issues that don't directly cause fund loss but deviate from best practices.

**Examples:**
- Gas optimization opportunities
- Missing events on state changes
- Suboptimal variable packing
- Using `memory` instead of `calldata` for read-only params
- Missing NatSpec comments
- No two-step ownership transfer (by design)

**Impact:** Minimal security impact. May affect gas costs or code maintainability.

**Action:** Fix when convenient. Good to address before mainnet deployment.

## Informational — Observations and Recommendations

**Definition:** Observations about code quality, documentation, or design patterns that don't affect security.

**Examples:**
- Style inconsistencies
- Missing documentation
- Suggestions for better patterns
- Positive observations (e.g., "uses OpenZeppelin's battle-tested libraries")
- Gas optimizations with minimal impact

**Impact:** None. Purely informational.

**Action:** Consider for code quality improvement.

## Chain-Specific Considerations

### Ethereum Mainnet
- 12-second block times
- High MEV activity — front-running is realistic
- Flash loans widely available

### L2s (Arbitrum, Optimism, Base)
- Different block time assumptions
- Sequencer downtime considerations
- Bridge contract risks
- Different gas cost profiles

### BSC / Polygon
- Faster block times (3s / 2s)
- Different validator sets
- Lower MEV but still present

### Avalanche / Faster Chains
- Sub-second finality on some networks
- Different reorg characteristics
