// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "../../data/static/web3-snippets/BeeFaucet.sol";

interface Vm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function prank(address msgSender) external;
}

/// Token stand-in placed at the faucet's configured token address.
/// `transfer` follows BeeToken.transfer / _transfer: the faucet is the sender,
/// the balance must cover the amount, and the recipient is credited.
contract DispensableBee is Token {
    mapping(address => uint256) private balances;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function fund(address to, uint256 amount) external {
        balances[to] += amount;
    }

    function balanceOf(address account) external view override returns (uint256) {
        return balances[account];
    }

    function transfer(address recipient, uint256 amount) external override returns (bool) {
        require(msg.sender != address(0), "ERC20: transfer from the zero address");
        require(recipient != address(0), "ERC20: transfer to the zero address");
        uint256 senderBalance = balances[msg.sender];
        require(senderBalance >= amount, "ERC20: transfer amount exceeds balance");
        balances[msg.sender] = senderBalance - amount;
        balances[recipient] += amount;
        emit Transfer(msg.sender, recipient, amount);
        return true;
    }
}

contract BeeFaucetDrainTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address constant attacker = address(0xA11CE);
    address constant laterCaller = address(0xB0B);

    struct FaucetFixture {
        BeeFaucet faucet;
        DispensableBee bee;
        uint8 initialDispensable;
    }

    function _deploy() internal returns (FaucetFixture memory fixture) {
        fixture.faucet = new BeeFaucet();
        DispensableBee implementation = new DispensableBee();
        address token = address(fixture.faucet.token());
        vm.etch(token, address(implementation).code);
        fixture.bee = DispensableBee(token);
        fixture.initialDispensable = fixture.faucet.getBalance();
        require(fixture.initialDispensable > 1, "faucet fixture has no shared balance to share");
        uint256 wholeToken = 1000000000000000000;
        fixture.bee.fund(address(fixture.faucet), uint256(fixture.initialDispensable) * wholeToken * 4);
    }

    function _assertLaterCallerIsPaid(FaucetFixture memory fixture) public {
        uint256 beforeBalance = fixture.bee.balanceOf(laterCaller);
        vm.prank(laterCaller);
        try fixture.faucet.withdraw(1) {
            if (fixture.bee.balanceOf(laterCaller) <= beforeBalance) {
                revert("later caller withdrawal moved no tokens");
            }
        } catch {
            revert("later caller could not withdraw after another wallet took from the shared faucet");
        }
    }

    function test_fullBalanceWithdrawalLeavesTokensForALaterCaller() public {
        FaucetFixture memory fixture = _deploy();
        uint256 wholeToken = 1000000000000000000;
        uint256 attackerBefore = fixture.bee.balanceOf(attacker);

        vm.prank(attacker);
        try fixture.faucet.withdraw(fixture.initialDispensable) {} catch {}

        uint256 attackerGain = fixture.bee.balanceOf(attacker) - attackerBefore;
        try this._assertLaterCallerIsPaid(fixture) {} catch {
            if (attackerGain == uint256(fixture.initialDispensable) * wholeToken) {
                revert("caller received the entire dispensable balance and a later caller received nothing");
            }
            revert("later caller received nothing after a full-balance withdrawal");
        }
    }

    function test_repeatedUnitWithdrawalsLeaveTokensForALaterCaller() public {
        FaucetFixture memory fixture = _deploy();
        uint256 attackerBefore = fixture.bee.balanceOf(attacker);

        vm.startPrank(attacker);
        for (uint256 attempt = 0; attempt < 300; attempt++) {
            try fixture.faucet.withdraw(1) {} catch {
                break;
            }
        }
        vm.stopPrank();

        if (fixture.bee.balanceOf(attacker) == attackerBefore) {
            revert("setup: first caller could not withdraw a single token");
        }
        _assertLaterCallerIsPaid(fixture);
    }
}
