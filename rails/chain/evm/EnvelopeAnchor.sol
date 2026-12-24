// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title EnvelopeAnchor
/// @notice Permissionless batch-root anchor implementing Envelope v1 spec section 7.5.
/// An anchor proves existence by consensus timestamp, never issuer authority.
contract EnvelopeAnchor {
    error ZeroRoot();
    error ZeroCount();
    error AlreadyAnchored(bytes32 root);

    struct AnchorRecord {
        uint64 count;
        uint64 timestampMs;
        address sender;
    }

    mapping(bytes32 => AnchorRecord) public anchors;

    event Anchored(
        bytes32 indexed root,
        uint64 count,
        uint64 timestampMs,
        address indexed sender
    );

    /// @notice Commits a 32-byte counted batch root and non-zero item count.
    function anchor(bytes32 root, uint64 count) external {
        if (root == bytes32(0)) revert ZeroRoot();
        if (count == 0) revert ZeroCount();
        if (anchors[root].count != 0) revert AlreadyAnchored(root);

        uint64 tsMs = uint64(block.timestamp) * 1000;
        anchors[root] = AnchorRecord({
            count: count,
            timestampMs: tsMs,
            sender: msg.sender
        });

        emit Anchored(root, count, tsMs, msg.sender);
    }

    function isAnchored(bytes32 root) external view returns (bool) {
        return anchors[root].count != 0;
    }
}
