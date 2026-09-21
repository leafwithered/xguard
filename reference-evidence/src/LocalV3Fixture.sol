// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.24;

interface IERC20Local {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract LocalToken {
    string public constant name = "EffectBind Local Token";
    string public constant symbol = "LOCAL";
    uint8 public constant decimals = 18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (balanceOf[msg.sender] < amount) return false;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 permitted = allowance[from][msg.sender];
        if (balanceOf[from] < amount || (permitted != type(uint256).max && permitted < amount)) return false;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        if (permitted != type(uint256).max) allowance[from][msg.sender] = permitted - amount;
        return true;
    }
}

contract LocalV3Router {
    address public tokenIn;
    address public tokenOut;

    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 deadline;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    function configure(address tokenIn_, address tokenOut_) external {
        tokenIn = tokenIn_;
        tokenOut = tokenOut_;
    }

    function exactInputSingle(ExactInputSingleParams calldata params) external returns (uint256 amountOut) {
        require(params.tokenIn == tokenIn && params.tokenOut == tokenOut, "TOKEN_PAIR");
        require(params.deadline >= block.timestamp, "DEADLINE");
        amountOut = params.amountIn * 2;
        require(amountOut >= params.amountOutMinimum, "SLIPPAGE");
        require(IERC20Local(params.tokenIn).transferFrom(msg.sender, address(this), params.amountIn), "IN_TRANSFER");
        require(IERC20Local(params.tokenOut).transfer(params.recipient, amountOut), "OUT_TRANSFER");
    }
}
