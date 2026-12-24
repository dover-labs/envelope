// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import "../EnvelopeAnchor.sol";

/// @notice Zero-dependency Foundry test suite for EnvelopeAnchor (runs offline without forge-std).
contract EnvelopeAnchorTest {
    function testAnchorStoresAndRejectsDuplicate() public {
        EnvelopeAnchor a = new EnvelopeAnchor();
        bytes32 root = keccak256("batch-1");
        a.anchor(root, 3);
        require(a.isAnchored(root), "expected root to be anchored");

        (bool ok,) = address(a).call(abi.encodeWithSelector(EnvelopeAnchor.anchor.selector, root, uint64(3)));
        require(!ok, "duplicate anchor must revert");
    }

    function testRejectsZeroRootAndZeroCount() public {
        EnvelopeAnchor a = new EnvelopeAnchor();
        (bool okZeroRoot,) = address(a).call(abi.encodeWithSelector(EnvelopeAnchor.anchor.selector, bytes32(0), uint64(1)));
        require(!okZeroRoot, "zero root must revert");

        (bool okZeroCount,) = address(a).call(abi.encodeWithSelector(EnvelopeAnchor.anchor.selector, keccak256("x"), uint64(0)));
        require(!okZeroCount, "zero count must revert");
    }
}
