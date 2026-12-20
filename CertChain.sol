// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CertChain - Academic Credential Verification
/// @notice Stores credential fingerprints, issuer permissions and revocation status.
/// @dev Keep student details off-chain. Submit a SHA-256 fingerprint as bytes32.
contract CertChain {
    address public regulator;

    struct Issuer {
        string name;
        bool active;
        uint256 registeredAt;
    }

    enum Status {
        NOT_FOUND,
        VALID,
        REVOKED
    }

    struct Credential {
        address issuer;
        uint256 issuedAt;
        uint256 issuedInBlock;
        bool exists;
        bool revoked;
        uint256 revokedAt;
        string revocationReason;
        string credentialURI;
    }

    mapping(address => Issuer) private issuers;
    mapping(bytes32 => Credential) private credentials;
    address[] private issuerAddresses;
    bytes32[] private credentialHashes;

    event RegulatorChanged(address indexed previousRegulator, address indexed newRegulator);
    event IssuerRegistered(address indexed issuer, string name);
    event IssuerStatusChanged(address indexed issuer, bool active);
    event CredentialIssued(
        bytes32 indexed credentialHash,
        address indexed issuer,
        uint256 issuedAt,
        string credentialURI
    );
    event CredentialRevoked(
        bytes32 indexed credentialHash,
        address indexed issuer,
        string reason,
        uint256 revokedAt
    );

    error NotRegulator();
    error NotActiveIssuer();
    error ZeroAddress();
    error InvalidName();
    error InvalidCredentialHash();
    error CredentialAlreadyExists();
    error CredentialNotFound();
    error NotOriginalIssuer();
    error AlreadyRevoked();
    error InvalidReason();

    modifier onlyRegulator() {
        if (msg.sender != regulator) revert NotRegulator();
        _;
    }

    modifier onlyActiveIssuer() {
        if (!issuers[msg.sender].active) revert NotActiveIssuer();
        _;
    }

    constructor() {
        regulator = msg.sender;
        emit RegulatorChanged(address(0), msg.sender);
    }

    /// @notice Transfer regulator authority to another wallet.
    function changeRegulator(address newRegulator) external onlyRegulator {
        if (newRegulator == address(0)) revert ZeroAddress();
        address previous = regulator;
        regulator = newRegulator;
        emit RegulatorChanged(previous, newRegulator);
    }

    /// @notice Register a university or other trusted credential issuer.
    function registerIssuer(address issuer, string calldata name) external onlyRegulator {
        if (issuer == address(0)) revert ZeroAddress();
        if (bytes(name).length == 0) revert InvalidName();
        if (!issuers[issuer].active) {
            issuerAddresses.push(issuer);
        }
        issuers[issuer] = Issuer({
            name: name,
            active: true,
            registeredAt: block.timestamp
        });
        emit IssuerRegistered(issuer, name);
    }

    /// @notice Enable or disable an issuer. Disabling does not erase past records.
    function setIssuerStatus(address issuer, bool active) external onlyRegulator {
        if (issuer == address(0)) revert ZeroAddress();
        if (bytes(issuers[issuer].name).length == 0) revert NotActiveIssuer();
        issuers[issuer].active = active;
        emit IssuerStatusChanged(issuer, active);
    }

    /// @notice Issue a credential using its off-chain SHA-256 fingerprint.
    /// @param credentialHash SHA-256 hash of the canonical credential JSON.
    /// @param credentialURI Optional URI to an encrypted/off-chain credential file.
    function issueCredential(bytes32 credentialHash, string calldata credentialURI)
        external
        onlyActiveIssuer
    {
        if (credentialHash == bytes32(0)) revert InvalidCredentialHash();
        if (credentials[credentialHash].exists) revert CredentialAlreadyExists();

        credentials[credentialHash] = Credential({
            issuer: msg.sender,
            issuedAt: block.timestamp,
            issuedInBlock: block.number,
            exists: true,
            revoked: false,
            revokedAt: 0,
            revocationReason: "",
            credentialURI: credentialURI
        });

        credentialHashes.push(credentialHash);
        emit CredentialIssued(credentialHash, msg.sender, block.timestamp, credentialURI);
    }

    /// @notice Revoke a credential. Only its original issuer may revoke it.
    function revokeCredential(bytes32 credentialHash, string calldata reason)
        external
        onlyActiveIssuer
    {
        Credential storage credential = credentials[credentialHash];
        if (!credential.exists) revert CredentialNotFound();
        if (credential.issuer != msg.sender) revert NotOriginalIssuer();
        if (credential.revoked) revert AlreadyRevoked();
        if (bytes(reason).length == 0) revert InvalidReason();

        credential.revoked = true;
        credential.revokedAt = block.timestamp;
        credential.revocationReason = reason;

        emit CredentialRevoked(credentialHash, msg.sender, reason, block.timestamp);
    }

    /// @notice Check whether a credential fingerprint is valid, revoked or absent.
    function verifyCredential(bytes32 credentialHash) external view returns (Status) {
        Credential storage credential = credentials[credentialHash];
        if (!credential.exists) return Status.NOT_FOUND;
        if (credential.revoked) return Status.REVOKED;
        return Status.VALID;
    }

    /// @notice Return the recorded details for a credential fingerprint.
    function getCredential(bytes32 credentialHash)
        external
        view
        returns (
            address issuer,
            uint256 issuedAt,
            uint256 issuedInBlock,
            bool exists,
            bool revoked,
            uint256 revokedAt,
            string memory revocationReason,
            string memory credentialURI
        )
    {
        Credential storage c = credentials[credentialHash];
        return (
            c.issuer,
            c.issuedAt,
            c.issuedInBlock,
            c.exists,
            c.revoked,
            c.revokedAt,
            c.revocationReason,
            c.credentialURI
        );
    }

    function getIssuer(address issuer)
        external
        view
        returns (string memory name, bool active, uint256 registeredAt)
    {
        Issuer storage i = issuers[issuer];
        return (i.name, i.active, i.registeredAt);
    }

    function getIssuerCount() external view returns (uint256) {
        return issuerAddresses.length;
    }

    function getIssuerAddress(uint256 index) external view returns (address) {
        return issuerAddresses[index];
    }

    function getCredentialCount() external view returns (uint256) {
        return credentialHashes.length;
    }

    function getCredentialHash(uint256 index) external view returns (bytes32) {
        return credentialHashes[index];
    }
}
