# Common Vulnerable Patterns and Fixes

Reference for known vulnerable Solidity patterns and their remediations.

## Pattern 1: Reentrancy via ETH Transfer

**Vulnerable:**
```solidity
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);
    (bool success, ) = msg.sender.call{value: amount}("");
    require(success);
    balances[msg.sender] -= amount;  // State update AFTER external call
}
```

**Fixed (CEI pattern):**
```solidity
function withdraw(uint256 amount) external nonReentrant {
    require(balances[msg.sender] >= amount);
    balances[msg.sender] -= amount;  // State update BEFORE external call
    (bool success, ) = msg.sender.call{value: amount}("");
    require(success);
}
```

## Pattern 2: Missing Zero-Address Check

**Vulnerable:**
```solidity
constructor(address initialOwner) {
    _transferOwnership(initialOwner);  // No zero-address check
}
```

**Fixed:**
```solidity
constructor(address initialOwner) {
    if (initialOwner == address(0)) {
        revert OwnableInvalidOwner(address(0));
    }
    _transferOwnership(initialOwner);
}
```

## Pattern 3: tx.origin Authorization

**Vulnerable:**
```solidity
function withdraw() external {
    require(tx.sender == owner);  // tx.origin can be manipulated
    payable(msg.sender).transfer(address(this).balance);
}
```

**Fixed:**
```solidity
function withdraw() external onlyOwner {
    payable(owner()).transfer(address(this).balance);
}
```

## Pattern 4: Unchecked Call Return

**Vulnerable:**
```solidity
function sendETH(address to, uint256 amount) external {
    to.call{value: amount}("");  // Return value ignored
}
```

**Fixed:**
```solidity
function sendETH(address to, uint256 amount) external {
    (bool success, ) = to.call{value: amount}("");
    require(success, "ETH transfer failed");
}
```

## Pattern 5: Single-Step Ownership Transfer

**Vulnerable (if wrong address is a concern):**
```solidity
function transferOwnership(address newOwner) external onlyOwner {
    _transferOwnership(newOwner);  // Irrevocable if wrong address
}
```

**Fixed (two-step):**
```solidity
function transferOwnership(address newOwner) external onlyOwner {
    pendingOwner = newOwner;  // Step 1: Propose
}

function acceptOwnership() external {
    require(msg.sender == pendingOwner);
    _transferOwnership(pendingOwner);  // Step 2: Accept
    pendingOwner = address(0);
}
```

## Pattern 6: Block Timestamp for Randomness

**Vulnerable:**
```solidity
function random() external view returns (uint256) {
    return uint256(keccak256(abi.encodePacked(block.timestamp)));
}
```

**Fixed:**
```solidity
// Use Chainlink VRF or similar commit-reveal scheme
function getRandomNumber() external returns (bytes32 requestId) {
    return COORDINATE.requestRandomWords(keyHash, subId, minimumRequestConfirmations, callbackGasLimit, numWords);
}
```

## Pattern 7: Unbounded Loop DoS

**Vulnerable:**
```solidity
function distribute(address[] calldata recipients, uint256[] calldata amounts) external onlyOwner {
    for (uint256 i = 0; i < recipients.length; i++) {
        _transfer(recipients[i], amounts[i]);  // Can run out of gas
    }
}
```

**Fixed (pull pattern):**
```solidity
mapping(address => uint256) public pendingWithdrawals;

function claim() external {
    uint256 amount = pendingWithdrawings[msg.sender];
    pendingWithdrawals[msg.sender] = 0;
    payable(msg.sender).transfer(amount);
}
```

## Pattern 8: Assembly Bypassing Safety

**Vulnerable:**
```solidity
function dangerous() external {
    assembly {
        // Direct storage manipulation, no safety checks
        sstore(0, caller())
    }
}
```

**Fixed:** Avoid inline assembly unless absolutely necessary. If needed, add explicit safety checks around it.

## Pattern 9: ERC20 approve Race Condition

**Vulnerable:**
```solidity
function approve(address spender, uint256 amount) external returns (bool) {
    allowance[msg.sender][spender] = amount;  // No protection for allowance change
    return true;
}
```

**Fixed:**
```solidity
function increaseAllowance(address spender, uint256 addedValue) external returns (bool) {
    allowance[msg.sender][spender] += addedValue;
    return true;
}

function decreaseAllowance(address spender, uint256 subtractedValue) external returns (bool) {
    uint256 currentAllowance = allowance[msg.sender][spender];
    if (currentAllowance < subtractedValue) revert();
    allowance[msg.sender][spender] = currentAllowance - subtractedValue;
    return true;
}
```

## Pattern 10: Uninitialized Proxy

**Vulnerable:**
```solidity
// No initializer modifier check
function initialize(address owner) external {
    _transferOwnership(owner);
}
```

**Fixed:**
```solidity
function initialize(address owner) external initializer {
    _transferOwner(owner);
}
// Uses OpenZeppelin's Initializable with `_disableInitializers()` in constructor
```
