// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    AccessControlDefaultAdminRules
} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/// @title CertificateRegistry
/// @notice On-chain registry of document fingerprints for calibration and conformity certificates.
///
/// An accredited issuer registers the SHA-256 hash of each certificate it issues (a PDF, a DCC XML
/// file, or any other byte string). Anyone holding the document can recompute the hash and ask the
/// registry whether it is valid, expired, revoked or superseded, and who issued it.
///
/// Only hashes and identifiers are stored. The registry never sees the document itself, so it holds
/// no personal data as long as issuers do not put personal data into certificate IDs.
///
/// Two issuance paths exist:
///  * `issue` stores one certificate per transaction and allows lookup by document hash alone.
///  * `issueBatch` stores only the Merkle root of many certificates. Each certificate is then
///    verified with its Merkle proof (`verifyBatchEntry`), which the issuer hands out with the document.
///
/// Roles:
///  * DEFAULT_ADMIN_ROLE (the accreditation authority) adds and removes issuers and can revoke any
///    certificate, for example after an issuer key compromise. Admin transfer is two-step and delayed.
///  * ISSUER_ROLE issues, revokes and supersedes its own certificates. It is granted only through
///    `addIssuer` so that every issuer has a public display name.
contract CertificateRegistry is AccessControlDefaultAdminRules {
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");

    enum Status {
        Unknown,
        Valid,
        Expired,
        Revoked,
        Superseded
    }

    struct Certificate {
        bytes32 docHash;
        address issuer;
        uint40 issuedAt;
        uint40 expiresAt; // 0 means no expiry
        uint40 revokedAt; // 0 means not revoked
        bytes32 supersededBy; // 0 means not superseded
    }

    struct Batch {
        address issuer;
        uint40 issuedAt;
        uint40 expiresAt;
        uint40 revokedAt;
        uint32 count; // declared by the issuer, informational only
    }

    struct IssuerInfo {
        string name;
        uint40 addedAt;
        uint40 removedAt; // 0 while the issuer holds ISSUER_ROLE
    }

    /// @notice Everything a verifier needs to show for one certificate.
    struct CertificateView {
        Status status;
        bytes32 certId;
        bytes32 docHash;
        address issuer;
        uint40 issuedAt;
        uint40 expiresAt;
        uint40 revokedAt;
        bytes32 supersededBy;
        bool issuerActive;
    }

    mapping(bytes32 certId => Certificate) private _certificates;
    mapping(bytes32 docHash => bytes32 certId) private _idByHash;
    mapping(bytes32 root => Batch) private _batches;
    mapping(bytes32 root => mapping(bytes32 certId => uint40 revokedAt)) private _batchEntryRevokedAt;
    mapping(address account => IssuerInfo) private _issuers;

    event IssuerAdded(address indexed issuer, string name);
    event IssuerRemoved(address indexed issuer);
    event CertificateIssued(
        bytes32 indexed certId, bytes32 indexed docHash, address indexed issuer, uint40 expiresAt
    );
    event CertificateRevoked(bytes32 indexed certId, address indexed by, string reason);
    event CertificateSuperseded(bytes32 indexed oldId, bytes32 indexed newId, address indexed issuer);
    event BatchIssued(bytes32 indexed root, address indexed issuer, uint32 count, uint40 expiresAt);
    event BatchRevoked(bytes32 indexed root, address indexed by, string reason);
    event BatchEntryRevoked(bytes32 indexed root, bytes32 indexed certId, address indexed by, string reason);

    error ZeroValue();
    error EmptyName();
    error UseAddIssuer();
    error AlreadyIssuer(address account);
    error NotIssuer(address account);
    error CertIdTaken(bytes32 certId);
    error HashAlreadyRegistered(bytes32 docHash, bytes32 existingCertId);
    error ExpiryInPast(uint40 expiresAt);
    error UnknownCertificate(bytes32 certId);
    error UnknownBatch(bytes32 root);
    error BatchExists(bytes32 root);
    error AlreadyRevoked();
    error AlreadySuperseded(bytes32 certId);
    error NotCertificateIssuer(address caller, address issuer);
    error CannotSupersede(bytes32 oldId, bytes32 newId);

    /// @param admin Initial accreditation authority.
    /// @param adminTransferDelay Seconds a pending admin transfer must wait before it can be accepted.
    constructor(address admin, uint48 adminTransferDelay)
        AccessControlDefaultAdminRules(adminTransferDelay, admin)
    {}

    // ---------------------------------------------------------------------------------------------
    // Issuer management
    // ---------------------------------------------------------------------------------------------

    /// @notice Accredit `account` as an issuer with a public display name.
    function addIssuer(address account, string calldata name) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (account == address(0)) revert ZeroValue();
        if (bytes(name).length == 0) revert EmptyName();
        if (hasRole(ISSUER_ROLE, account)) revert AlreadyIssuer(account);
        _issuers[account] = IssuerInfo({name: name, addedAt: uint40(block.timestamp), removedAt: 0});
        _grantRole(ISSUER_ROLE, account);
        emit IssuerAdded(account, name);
    }

    /// @notice Withdraw accreditation from `account`. Its existing certificates keep their status,
    /// and verifiers see `issuerActive == false` next to them.
    function removeIssuer(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (!hasRole(ISSUER_ROLE, account)) revert NotIssuer(account);
        _revokeRole(ISSUER_ROLE, account);
    }

    /// @dev ISSUER_ROLE may only be granted through `addIssuer`, which records a name.
    function grantRole(bytes32 role, address account) public override {
        if (role == ISSUER_ROLE) revert UseAddIssuer();
        super.grantRole(role, account);
    }

    /// @dev Keeps issuer metadata in step however the role is lost (removeIssuer, revokeRole, renounceRole).
    function _revokeRole(bytes32 role, address account) internal override returns (bool revoked) {
        revoked = super._revokeRole(role, account);
        if (revoked && role == ISSUER_ROLE) {
            _issuers[account].removedAt = uint40(block.timestamp);
            emit IssuerRemoved(account);
        }
    }

    function getIssuer(address account) external view returns (IssuerInfo memory info, bool active) {
        return (_issuers[account], hasRole(ISSUER_ROLE, account));
    }

    // ---------------------------------------------------------------------------------------------
    // Single certificates
    // ---------------------------------------------------------------------------------------------

    /// @notice Register one certificate.
    /// @param certId keccak256 of the issuer's human-readable certificate number.
    /// @param docHash SHA-256 of the exact document bytes.
    /// @param expiresAt Unix time the certificate stops being valid, or 0 for no expiry.
    function issue(bytes32 certId, bytes32 docHash, uint40 expiresAt) external onlyRole(ISSUER_ROLE) {
        if (certId == bytes32(0) || docHash == bytes32(0)) revert ZeroValue();
        if (_certificates[certId].issuer != address(0)) revert CertIdTaken(certId);
        bytes32 existing = _idByHash[docHash];
        if (existing != bytes32(0)) revert HashAlreadyRegistered(docHash, existing);
        _checkExpiry(expiresAt);

        _certificates[certId] = Certificate({
            docHash: docHash,
            issuer: msg.sender,
            issuedAt: uint40(block.timestamp),
            expiresAt: expiresAt,
            revokedAt: 0,
            supersededBy: bytes32(0)
        });
        _idByHash[docHash] = certId;
        emit CertificateIssued(certId, docHash, msg.sender, expiresAt);
    }

    /// @notice Revoke a certificate. Callable by the issuer that issued it (while still accredited)
    /// or by the admin. Revocation is permanent.
    function revoke(bytes32 certId, string calldata reason) external {
        Certificate storage cert = _certificates[certId];
        if (cert.issuer == address(0)) revert UnknownCertificate(certId);
        if (cert.revokedAt != 0) revert AlreadyRevoked();
        _checkIssuerOrAdmin(cert.issuer);
        cert.revokedAt = uint40(block.timestamp);
        emit CertificateRevoked(certId, msg.sender, reason);
    }

    /// @notice Mark `oldId` as replaced by `newId`, for example after a corrected reissue.
    /// Both must be live certificates of the caller. `newId` must be issued first.
    function supersede(bytes32 oldId, bytes32 newId) external onlyRole(ISSUER_ROLE) {
        Certificate storage oldCert = _certificates[oldId];
        Certificate storage newCert = _certificates[newId];
        if (oldCert.issuer == address(0)) revert UnknownCertificate(oldId);
        if (newCert.issuer == address(0)) revert UnknownCertificate(newId);
        if (oldCert.issuer != msg.sender) revert NotCertificateIssuer(msg.sender, oldCert.issuer);
        if (newCert.issuer != msg.sender) revert NotCertificateIssuer(msg.sender, newCert.issuer);
        if (oldCert.supersededBy != bytes32(0)) revert AlreadySuperseded(oldId);
        // A superseded or revoked replacement, or a self-reference, would create a dead end or a cycle.
        if (
            oldId == newId || oldCert.revokedAt != 0 || newCert.revokedAt != 0
                || newCert.supersededBy != bytes32(0)
        ) revert CannotSupersede(oldId, newId);

        oldCert.supersededBy = newId;
        emit CertificateSuperseded(oldId, newId, msg.sender);
    }

    /// @notice Look up a certificate by the SHA-256 hash of the document.
    function verify(bytes32 docHash) external view returns (CertificateView memory) {
        return _view(_idByHash[docHash]);
    }

    /// @notice Look up a certificate by its ID.
    function getCertificate(bytes32 certId) external view returns (CertificateView memory) {
        return _view(certId);
    }

    // ---------------------------------------------------------------------------------------------
    // Merkle batches
    // ---------------------------------------------------------------------------------------------

    /// @notice Register many certificates in one transaction by committing to their Merkle root.
    /// Leaves are `batchLeaf(certId, docHash)`; inner nodes hash sorted pairs (OpenZeppelin MerkleProof).
    function issueBatch(bytes32 root, uint32 count, uint40 expiresAt) external onlyRole(ISSUER_ROLE) {
        if (root == bytes32(0) || count == 0) revert ZeroValue();
        if (_batches[root].issuer != address(0)) revert BatchExists(root);
        _checkExpiry(expiresAt);
        _batches[root] = Batch({
            issuer: msg.sender,
            issuedAt: uint40(block.timestamp),
            expiresAt: expiresAt,
            revokedAt: 0,
            count: count
        });
        emit BatchIssued(root, msg.sender, count, expiresAt);
    }

    /// @notice Revoke every certificate in a batch.
    function revokeBatch(bytes32 root, string calldata reason) external {
        Batch storage batch = _batches[root];
        if (batch.issuer == address(0)) revert UnknownBatch(root);
        if (batch.revokedAt != 0) revert AlreadyRevoked();
        _checkIssuerOrAdmin(batch.issuer);
        batch.revokedAt = uint40(block.timestamp);
        emit BatchRevoked(root, msg.sender, reason);
    }

    /// @notice Revoke one certificate inside a batch. No proof is needed: only the batch issuer or
    /// the admin can call this, and an ID that is not in the batch is simply never looked up.
    function revokeBatchEntry(bytes32 root, bytes32 certId, string calldata reason) external {
        Batch storage batch = _batches[root];
        if (batch.issuer == address(0)) revert UnknownBatch(root);
        if (certId == bytes32(0)) revert ZeroValue();
        if (_batchEntryRevokedAt[root][certId] != 0) revert AlreadyRevoked();
        _checkIssuerOrAdmin(batch.issuer);
        _batchEntryRevokedAt[root][certId] = uint40(block.timestamp);
        emit BatchEntryRevoked(root, certId, msg.sender, reason);
    }

    /// @notice Verify a certificate that was issued in a batch.
    /// @return v Status is Unknown if the batch does not exist or the proof does not match.
    function verifyBatchEntry(bytes32 root, bytes32 certId, bytes32 docHash, bytes32[] calldata proof)
        external
        view
        returns (CertificateView memory v)
    {
        Batch storage batch = _batches[root];
        if (batch.issuer == address(0)) return v;
        if (!MerkleProof.verifyCalldata(proof, root, batchLeaf(certId, docHash))) return v;

        uint40 entryRevokedAt = _batchEntryRevokedAt[root][certId];
        uint40 revokedAt = batch.revokedAt != 0 ? batch.revokedAt : entryRevokedAt;
        v = CertificateView({
            status: _status(revokedAt, bytes32(0), batch.expiresAt),
            certId: certId,
            docHash: docHash,
            issuer: batch.issuer,
            issuedAt: batch.issuedAt,
            expiresAt: batch.expiresAt,
            revokedAt: revokedAt,
            supersededBy: bytes32(0),
            issuerActive: hasRole(ISSUER_ROLE, batch.issuer)
        });
    }

    function getBatch(bytes32 root) external view returns (Batch memory) {
        return _batches[root];
    }

    /// @notice Leaf encoding for batch trees. Double hashing keeps a leaf from being mistaken for an
    /// inner node (second-preimage protection).
    function batchLeaf(bytes32 certId, bytes32 docHash) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(certId, docHash))));
    }

    // ---------------------------------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------------------------------

    function _view(bytes32 certId) private view returns (CertificateView memory v) {
        Certificate storage cert = _certificates[certId];
        if (cert.issuer == address(0)) return v;
        v = CertificateView({
            status: _status(cert.revokedAt, cert.supersededBy, cert.expiresAt),
            certId: certId,
            docHash: cert.docHash,
            issuer: cert.issuer,
            issuedAt: cert.issuedAt,
            expiresAt: cert.expiresAt,
            revokedAt: cert.revokedAt,
            supersededBy: cert.supersededBy,
            issuerActive: hasRole(ISSUER_ROLE, cert.issuer)
        });
    }

    /// @dev Precedence: Revoked, then Superseded, then Expired, then Valid.
    function _status(uint40 revokedAt, bytes32 supersededBy, uint40 expiresAt) private view returns (Status) {
        if (revokedAt != 0) return Status.Revoked;
        if (supersededBy != bytes32(0)) return Status.Superseded;
        if (expiresAt != 0 && block.timestamp >= expiresAt) return Status.Expired;
        return Status.Valid;
    }

    function _checkExpiry(uint40 expiresAt) private view {
        if (expiresAt != 0 && expiresAt <= block.timestamp) revert ExpiryInPast(expiresAt);
    }

    /// @dev The original issuer may act only while it is still accredited; the admin may always act.
    function _checkIssuerOrAdmin(address issuer) private view {
        if (hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) return;
        if (msg.sender == issuer && hasRole(ISSUER_ROLE, msg.sender)) return;
        revert NotCertificateIssuer(msg.sender, issuer);
    }
}
