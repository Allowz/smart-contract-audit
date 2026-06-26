// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title VulnerableVault - INTENTIONALLY VULNERABLE for testing
/// @notice This contract has deliberate security flaws
contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;

    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    // VULNERABILITY: Reentrancy - state updated after external call
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient balance");
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        balances[msg.sender] -= amount;  // State update AFTER external call
        totalDeposits -= amount;
        emit Withdrawal(msg.sender, amount);
    }

    // VULNERABILITY: No access control - anyone can sweep
    function sweep(address token, uint256 amount) external {
        // Should be onlyOwner but missing
        IERC20(token).transfer(msg.sender, amount);
    }

    // VULENERABILITY: tx.origin for authentication
    function emergencyWithdraw() external {
        require(tx.origin == owner, "Not authorized");
        payable(msg.sender).transfer(address(this).balance);
    }

    // VULNERABILITY: Unchecked return value
    function sendETH(address to, uint256 amount) external {
        to.call{value: amount}("");
    }

    receive() external payable {}
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}
