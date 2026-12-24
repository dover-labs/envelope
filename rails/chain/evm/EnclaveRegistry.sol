// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title EnclaveRegistry
/// @notice Measurement allowlist and enclave-key registry implementing Envelope v1 spec section 7.5 and 9.3.
contract EnclaveRegistry {
    error NotAdmin();
    error BadPcrLength();
    error DebugEnclaveRejected();
    error MeasurementNotAllowed();
    error ZeroPublicKey();
    error AlreadyRegistered(bytes32 enclaveId);

    struct Allowlist {
        address admin;
        uint64 maxAgeMs;
        bool exists;
    }

    struct EnclaveRecord {
        bytes32 allowlistId;
        bytes32 ed25519PublicKey;
        bytes32 measurementHash;
        uint64 attestedMs;
    }

    mapping(bytes32 => Allowlist) public allowlists;
    mapping(bytes32 => mapping(bytes32 => bool)) public allowedMeasurements;
    mapping(bytes32 => EnclaveRecord) public enclaves;

    event AllowlistCreated(bytes32 indexed allowlistId, address indexed admin, uint64 maxAgeMs);
    event MeasurementUpdated(bytes32 indexed allowlistId, bytes32 indexed measurementHash, bool allowed);
    event EnclaveRegistered(
        bytes32 indexed enclaveId,
        bytes32 indexed allowlistId,
        bytes32 ed25519PublicKey,
        bytes32 measurementHash,
        uint64 attestedMs
    );

    function createAllowlist(bytes32 allowlistId, uint64 maxAgeMs) external {
        if (allowlists[allowlistId].exists) revert AlreadyRegistered(allowlistId);
        allowlists[allowlistId] = Allowlist({ admin: msg.sender, maxAgeMs: maxAgeMs, exists: true });
        emit AllowlistCreated(allowlistId, msg.sender, maxAgeMs);
    }

    function setMeasurement(
        bytes32 allowlistId,
        bytes calldata pcr0,
        bytes calldata pcr1,
        bytes calldata pcr2,
        bool allowed
    ) external {
        Allowlist storage al = allowlists[allowlistId];
        if (!al.exists || al.admin != msg.sender) revert NotAdmin();
        if (pcr0.length != 48 || pcr1.length != 48 || pcr2.length != 48) revert BadPcrLength();
        if (_isAllZero(pcr0)) revert DebugEnclaveRejected();

        bytes32 mHash = keccak256(abi.encodePacked(pcr0, pcr1, pcr2));
        allowedMeasurements[allowlistId][mHash] = allowed;
        emit MeasurementUpdated(allowlistId, mHash, allowed);
    }

    function registerEnclave(
        bytes32 allowlistId,
        bytes32 ed25519PublicKey,
        bytes32 measurementHash,
        uint64 attestedMs
    ) external returns (bytes32 enclaveId) {
        Allowlist storage al = allowlists[allowlistId];
        if (!al.exists || al.admin != msg.sender) revert NotAdmin();
        if (ed25519PublicKey == bytes32(0)) revert ZeroPublicKey();
        if (!allowedMeasurements[allowlistId][measurementHash]) revert MeasurementNotAllowed();

        enclaveId = keccak256(abi.encodePacked(allowlistId, ed25519PublicKey, measurementHash, attestedMs));
        if (enclaves[enclaveId].attestedMs != 0) revert AlreadyRegistered(enclaveId);

        enclaves[enclaveId] = EnclaveRecord({
            allowlistId: allowlistId,
            ed25519PublicKey: ed25519PublicKey,
            measurementHash: measurementHash,
            attestedMs: attestedMs
        });
        emit EnclaveRegistered(enclaveId, allowlistId, ed25519PublicKey, measurementHash, attestedMs);
    }

    function isCurrent(bytes32 enclaveId, uint64 nowMs) external view returns (bool) {
        EnclaveRecord storage rec = enclaves[enclaveId];
        if (rec.attestedMs == 0) return false;
        Allowlist storage al = allowlists[rec.allowlistId];
        if (!al.exists || !allowedMeasurements[rec.allowlistId][rec.measurementHash]) return false;
        if (nowMs <= rec.attestedMs) return true;
        return (nowMs - rec.attestedMs) <= al.maxAgeMs;
    }

    function _isAllZero(bytes calldata data) private pure returns (bool) {
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] != 0) return false;
        }
        return true;
    }
}
