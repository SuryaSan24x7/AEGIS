import type { SourceFile } from "./types";

/**
 * Intentionally vulnerable demo project used by the "Load demo contract" flow.
 * Exercises the majority of built-in detectors end-to-end.
 */

const VAULT_SOL = `// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

/// @notice A deliberately vulnerable vault + lottery for scanner demos.
/// @dev DO NOT DEPLOY. Used to demonstrate the Aegis detection engine.
contract AegisVault {
    mapping(address => uint256) public balances;
    address[] public depositors;
    address public owner;
    uint256 public unlockTime;
    uint256 public feeBps;
    address public treasury = 0x71C7656EC7ab88b098defB751B7401B5f6d8976F;

    event Deposit(address indexed user, uint256 amount);

    constructor() {
        owner = msg.sender;
        unlockTime = block.timestamp + 7 days;
    }

    modifier onlyOwner() {
        require(tx.origin == owner, "not owner");
        _;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        depositors.push(msg.sender);
        emit Deposit(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
    }

    function emergencyDrain(address payable to) public {
        to.transfer(address(this).balance);
    }

    function pickWinner() public view returns (address) {
        require(block.timestamp > unlockTime, "locked");
        uint256 idx = uint256(blockhash(block.number - 1)) % depositors.length;
        return depositors[idx];
    }

    function distributeAll() public onlyOwner {
        for (uint256 i = 0; i < depositors.length; i++) {
            uint256 share = balances[depositors[i]] / 100 * feeBps;
            payable(depositors[i]).send(share);
        }
    }

    function setFee(uint256 newFee) public onlyOwner {
        feeBps = newFee;
    }

    function setTreasury(address newTreasury) public onlyOwner {
        treasury = newTreasury;
    }

    function kill() public {
        selfdestruct(payable(owner));
    }

    receive() external payable {}
}
`;

const FOUNDRY_TOML = `[profile.default]
src = "contracts"
out = "out"
solc = "0.7.6"
`;

export const DEMO_FILES: SourceFile[] = [
  { path: "contracts/AegisVault.sol", content: VAULT_SOL },
  { path: "foundry.toml", content: FOUNDRY_TOML },
];

export const DEMO_LABEL = "Demo: AegisVault.sol (intentionally vulnerable)";
