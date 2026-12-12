// SPDX-License-Identifier: MIT
pragma solidity ^0.6.12;

import "../../../data/static/web3-snippets/ETHWalletBank.sol";

interface Vm {
    function deal(address account, uint256 newBalance) external;
}

// Receiver that calls withdraw again while the bank's ether transfer is in progress.
contract ReenteringWithdrawer {
    ETHWalletBank public bank;
    bool public reenter;
    uint256 public reentries;

    function arm(ETHWalletBank _bank) external {
        bank = _bank;
    }

    function setReenter(bool enabled) external {
        reenter = enabled;
        reentries = 0;
    }

    function deposit() external payable {
        bank.ethdeposit{value: msg.value}(address(this));
    }

    function attack() external {
        bank.withdraw(0.1 ether);
    }

    function withdrawOnce() external {
        bank.withdraw(0.1 ether);
    }

    receive() external payable {
        // Two reentries: the bank's counter still sends on the first two calls.
        if (reenter && reentries < 2 && address(bank).balance >= 0.1 ether) {
            reentries += 1;
            bank.withdraw(0.1 ether);
        }
    }
}

// Receiver that never calls back into the bank.
contract PassiveWithdrawer {
    function deposit(ETHWalletBank bank) external payable {
        bank.ethdeposit{value: msg.value}(address(this));
    }

    function withdraw(ETHWalletBank bank) external {
        bank.withdraw(0.1 ether);
    }

    receive() external payable {}
}

contract ETHWalletBankReentrancyTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint256 internal constant DEPOSIT = 0.1 ether;
    uint256 internal constant OTHER_DEPOSIT = 1 ether;

    ETHWalletBank internal bank;
    ReenteringWithdrawer internal thief;
    PassiveWithdrawer internal honest;

    function setUp() public {
        vm.deal(address(this), 10 ether);
        bank = new ETHWalletBank();
        thief = new ReenteringWithdrawer();
        honest = new PassiveWithdrawer();
        thief.arm(bank);
    }

    // A shopper who does not reenter can withdraw the 0.1 ether they deposited.
    function testHonestWithdrawPaysOnlyRecordedBalance() public {
        honest.deposit{value: DEPOSIT}(bank);
        uint256 before = address(honest).balance;
        honest.withdraw(bank);

        require(address(honest).balance == before + DEPOSIT, "honest withdraw paid the wrong amount");
        require(bank.balanceOf(address(honest)) == 0, "honest balance was not cleared");
        require(address(bank).balance == 0, "bank kept ether after a full withdrawal");
    }

    function _depositOtherShopperAndAttack() internal returns (address otherShopper, uint256 thiefEthBefore) {
        otherShopper = address(0x1111111111111111111111111111111111111111);
        bank.ethdeposit{value: OTHER_DEPOSIT}(otherShopper);
        thief.deposit{value: DEPOSIT}();
        thiefEthBefore = address(thief).balance;

        thief.setReenter(true);
        // May revert once the bank records the withdrawal before sending ether.
        (bool attackSucceeded,) = address(thief).call(abi.encodeWithSignature("attack()"));
        thief.setReenter(false);

        // A wrapped credit lets later 0.1 ether withdrawals empty the contract.
        if (attackSucceeded) {
            for (uint256 i = 0; i < 20; i++) {
                (bool withdrew,) = address(thief).call(abi.encodeWithSignature("withdrawOnce()"));
                if (!withdrew) {
                    break;
                }
            }
        }
    }

    function testReentrantWithdrawCannotExtractMoreEtherThanDeposited() public {
        (, uint256 thiefEthBefore) = _depositOtherShopperAndAttack();
        require(
            address(thief).balance <= thiefEthBefore + DEPOSIT,
            "attacker extracted more ether than deposited"
        );
    }

    function testReentrantWithdrawCannotWrapInternalBalance() public {
        _depositOtherShopperAndAttack();
        require(
            bank.balanceOf(address(thief)) <= DEPOSIT,
            "internal balance wrapped or exceeded the deposit"
        );
    }

    function testReentrantWithdrawLeavesOtherDepositorsEther() public {
        (address otherShopper,) = _depositOtherShopperAndAttack();
        require(
            address(bank).balance >= OTHER_DEPOSIT,
            "contract no longer holds the other depositor's ether"
        );
        require(
            bank.balanceOf(otherShopper) == OTHER_DEPOSIT,
            "other depositor credit changed"
        );
    }
}
