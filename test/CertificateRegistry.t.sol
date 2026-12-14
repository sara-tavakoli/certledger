// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {
    IAccessControlDefaultAdminRules
} from "@openzeppelin/contracts/access/extensions/IAccessControlDefaultAdminRules.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";

contract CertificateRegistryTest is Test {
    CertificateRegistry internal reg;

    address internal admin = makeAddr("admin");
    address internal lab = makeAddr("lab");
    address internal otherLab = makeAddr("otherLab");
    address internal attacker = makeAddr("attacker");
    bytes32 internal issuerRole;
    bytes32 internal adminRole;

    bytes32 internal constant ID1 = keccak256("CAL-2026-0001");
    bytes32 internal constant ID2 = keccak256("CAL-2026-0002");
    bytes32 internal H1 = sha256("certificate one"); // storage: sha256 is a precompile call
    bytes32 internal H2 = sha256("certificate two");

    uint48 internal constant ADMIN_DELAY = 3 days;
    uint40 internal constant ONE_YEAR = 365 days;

    function setUp() public {
        vm.warp(1_767_225_600); // 2026-01-01
        reg = new CertificateRegistry(admin, ADMIN_DELAY);
        issuerRole = reg.ISSUER_ROLE();
        adminRole = reg.DEFAULT_ADMIN_ROLE();
        vm.startPrank(admin);
        reg.addIssuer(lab, "Example Calibration Lab");
        reg.addIssuer(otherLab, "Other Lab");
        vm.stopPrank();
    }

    function _in(uint40 secs) internal view returns (uint40) {
        return uint40(block.timestamp) + secs;
    }

    function _issue(address who, bytes32 id, bytes32 h) internal {
        vm.prank(who);
        reg.issue(id, h, _in(ONE_YEAR));
    }

    // ------------------------------------------------------------------ deployment and issuers

    function test_ConstructorSetsAdmin() public view {
        assertTrue(reg.hasRole(adminRole, admin));
        assertEq(reg.defaultAdmin(), admin);
        assertEq(reg.defaultAdminDelay(), ADMIN_DELAY);
    }

    function test_AddIssuerStoresMetadata() public view {
        (CertificateRegistry.IssuerInfo memory info, bool active) = reg.getIssuer(lab);
        assertEq(info.name, "Example Calibration Lab");
        assertEq(info.addedAt, block.timestamp);
        assertEq(info.removedAt, 0);
        assertTrue(active);
    }

    function test_AddIssuerEmits() public {
        address n = makeAddr("new");
        vm.expectEmit(address(reg));
        emit CertificateRegistry.IssuerAdded(n, "New Lab");
        vm.prank(admin);
        reg.addIssuer(n, "New Lab");
    }

    function test_AddIssuerRejectsBadInput() public {
        vm.startPrank(admin);
        vm.expectRevert(CertificateRegistry.ZeroValue.selector);
        reg.addIssuer(address(0), "x");
        vm.expectRevert(CertificateRegistry.EmptyName.selector);
        reg.addIssuer(makeAddr("n"), "");
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.AlreadyIssuer.selector, lab));
        reg.addIssuer(lab, "again");
        vm.stopPrank();
    }

    function test_RemoveIssuer() public {
        vm.warp(block.timestamp + 10);
        vm.expectEmit(address(reg));
        emit CertificateRegistry.IssuerRemoved(lab);
        vm.prank(admin);
        reg.removeIssuer(lab);
        (CertificateRegistry.IssuerInfo memory info, bool active) = reg.getIssuer(lab);
        assertFalse(active);
        assertEq(info.removedAt, block.timestamp);
        assertEq(info.name, "Example Calibration Lab", "name is kept for history");
    }

    function test_RemoveIssuerRejectsNonIssuer() public {
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.NotIssuer.selector, attacker));
        reg.removeIssuer(attacker);
    }

    function test_ReAddIssuerClearsRemovedAt() public {
        vm.startPrank(admin);
        reg.removeIssuer(lab);
        reg.addIssuer(lab, "Example Calibration Lab (re-accredited)");
        vm.stopPrank();
        (CertificateRegistry.IssuerInfo memory info, bool active) = reg.getIssuer(lab);
        assertTrue(active);
        assertEq(info.removedAt, 0);
    }

    function test_GrantRoleCannotBypassAddIssuer() public {
        bytes32 role = issuerRole;
        vm.prank(admin);
        vm.expectRevert(CertificateRegistry.UseAddIssuer.selector);
        reg.grantRole(role, attacker);
    }

    function test_RevokeRoleAndRenounceUpdateMetadata() public {
        bytes32 role = issuerRole;
        vm.prank(admin);
        reg.revokeRole(role, lab);
        (CertificateRegistry.IssuerInfo memory info,) = reg.getIssuer(lab);
        assertGt(info.removedAt, 0);

        vm.prank(otherLab);
        reg.renounceRole(role, otherLab);
        (info,) = reg.getIssuer(otherLab);
        assertGt(info.removedAt, 0);
        assertFalse(reg.hasRole(role, otherLab));
    }

    function test_AdminTransferIsTwoStepAndDelayed() public {
        address next = makeAddr("nextAdmin");
        vm.prank(admin);
        reg.beginDefaultAdminTransfer(next);

        vm.prank(next);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControlDefaultAdminRules.AccessControlEnforcedDefaultAdminDelay.selector,
                uint48(block.timestamp + ADMIN_DELAY)
            )
        );
        reg.acceptDefaultAdminTransfer();

        vm.warp(block.timestamp + ADMIN_DELAY + 1);
        vm.prank(next);
        reg.acceptDefaultAdminTransfer();
        assertEq(reg.defaultAdmin(), next);
        assertFalse(reg.hasRole(adminRole, admin));
    }

    // ------------------------------------------------------------------ issue

    function test_IssueAndVerify() public {
        uint40 exp = _in(ONE_YEAR);
        vm.expectEmit(address(reg));
        emit CertificateRegistry.CertificateIssued(ID1, H1, lab, exp);
        vm.prank(lab);
        reg.issue(ID1, H1, exp);

        CertificateRegistry.CertificateView memory v = reg.verify(H1);
        assertEq(uint8(v.status), uint8(CertificateRegistry.Status.Valid));
        assertEq(v.certId, ID1);
        assertEq(v.docHash, H1);
        assertEq(v.issuer, lab);
        assertEq(v.issuedAt, block.timestamp);
        assertEq(v.expiresAt, exp);
        assertEq(v.revokedAt, 0);
        assertEq(v.supersededBy, bytes32(0));
        assertTrue(v.issuerActive);

        CertificateRegistry.CertificateView memory byId = reg.getCertificate(ID1);
        assertEq(keccak256(abi.encode(byId)), keccak256(abi.encode(v)));
    }

    function test_IssueWithoutExpiry() public {
        vm.prank(lab);
        reg.issue(ID1, H1, 0);
        vm.warp(block.timestamp + 100 * 365 days);
        assertEq(uint8(reg.verify(H1).status), uint8(CertificateRegistry.Status.Valid));
    }

    function test_UnknownHashAndId() public view {
        CertificateRegistry.CertificateView memory v = reg.verify(H1);
        assertEq(uint8(v.status), uint8(CertificateRegistry.Status.Unknown));
        assertEq(v.issuer, address(0));
        assertEq(uint8(reg.getCertificate(ID1).status), uint8(CertificateRegistry.Status.Unknown));
    }

    function test_IssueRejectsZeroValues() public {
        vm.startPrank(lab);
        vm.expectRevert(CertificateRegistry.ZeroValue.selector);
        reg.issue(bytes32(0), H1, 0);
        vm.expectRevert(CertificateRegistry.ZeroValue.selector);
        reg.issue(ID1, bytes32(0), 0);
        vm.stopPrank();
    }

    function test_IssueRejectsDuplicateId() public {
        _issue(lab, ID1, H1);
        vm.prank(otherLab);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CertIdTaken.selector, ID1));
        reg.issue(ID1, H2, 0);
    }

    function test_IssueRejectsDuplicateHash() public {
        _issue(lab, ID1, H1);
        vm.prank(otherLab);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.HashAlreadyRegistered.selector, H1, ID1));
        reg.issue(ID2, H1, 0);
    }

    function test_IssueRejectsPastExpiry() public {
        uint40 now_ = uint40(block.timestamp);
        vm.startPrank(lab);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.ExpiryInPast.selector, now_));
        reg.issue(ID1, H1, now_);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.ExpiryInPast.selector, now_ - 1));
        reg.issue(ID1, H1, now_ - 1);
        vm.stopPrank();
    }

    function test_CertificateExpires() public {
        _issue(lab, ID1, H1);
        vm.warp(block.timestamp + ONE_YEAR - 1);
        assertEq(uint8(reg.verify(H1).status), uint8(CertificateRegistry.Status.Valid));
        vm.warp(block.timestamp + 1);
        assertEq(uint8(reg.verify(H1).status), uint8(CertificateRegistry.Status.Expired));
    }

    function test_RemovedIssuerCannotIssue() public {
        vm.prank(admin);
        reg.removeIssuer(lab);
        vm.prank(lab);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, lab, issuerRole)
        );
        reg.issue(ID1, H1, 0);
    }

    function test_RemovedIssuerCertificatesKeepStatusButFlagIssuer() public {
        _issue(lab, ID1, H1);
        vm.prank(admin);
        reg.removeIssuer(lab);
        CertificateRegistry.CertificateView memory v = reg.verify(H1);
        assertEq(uint8(v.status), uint8(CertificateRegistry.Status.Valid));
        assertFalse(v.issuerActive);
    }

    // ------------------------------------------------------------------ revoke

    function test_IssuerRevokesOwnCertificate() public {
        _issue(lab, ID1, H1);
        vm.warp(block.timestamp + 5);
        vm.expectEmit(address(reg));
        emit CertificateRegistry.CertificateRevoked(ID1, lab, "out of tolerance");
        vm.prank(lab);
        reg.revoke(ID1, "out of tolerance");
        CertificateRegistry.CertificateView memory v = reg.verify(H1);
        assertEq(uint8(v.status), uint8(CertificateRegistry.Status.Revoked));
        assertEq(v.revokedAt, block.timestamp);
    }

    function test_AdminCanRevokeAnyCertificate() public {
        _issue(lab, ID1, H1);
        vm.prank(admin);
        reg.revoke(ID1, "issuer key compromised");
        assertEq(uint8(reg.verify(H1).status), uint8(CertificateRegistry.Status.Revoked));
    }

    function test_AdminCanRevokeAfterIssuerRemoved() public {
        _issue(lab, ID1, H1);
        vm.startPrank(admin);
        reg.removeIssuer(lab);
        reg.revoke(ID1, "issued after key compromise");
        vm.stopPrank();
        assertEq(uint8(reg.verify(H1).status), uint8(CertificateRegistry.Status.Revoked));
    }

    function test_OtherIssuerCannotRevoke() public {
        _issue(lab, ID1, H1);
        vm.prank(otherLab);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.NotCertificateIssuer.selector, otherLab, lab)
        );
        reg.revoke(ID1, "sabotage");
    }

    function test_RemovedIssuerCannotRevoke() public {
        _issue(lab, ID1, H1);
        vm.prank(admin);
        reg.removeIssuer(lab);
        vm.prank(lab);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.NotCertificateIssuer.selector, lab, lab));
        reg.revoke(ID1, "x");
    }

    function test_RevokeUnknownAndTwice() public {
        vm.prank(lab);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.UnknownCertificate.selector, ID1));
        reg.revoke(ID1, "x");

        _issue(lab, ID1, H1);
        vm.startPrank(lab);
        reg.revoke(ID1, "x");
        vm.expectRevert(CertificateRegistry.AlreadyRevoked.selector);
        reg.revoke(ID1, "y");
        vm.stopPrank();
    }

    function test_RevokedTakesPrecedenceOverExpired() public {
        _issue(lab, ID1, H1);
        vm.prank(lab);
        reg.revoke(ID1, "x");
        vm.warp(block.timestamp + 2 * ONE_YEAR);
        assertEq(uint8(reg.verify(H1).status), uint8(CertificateRegistry.Status.Revoked));
    }

    // ------------------------------------------------------------------ supersede

    function test_Supersede() public {
        _issue(lab, ID1, H1);
        _issue(lab, ID2, H2);
        vm.expectEmit(address(reg));
        emit CertificateRegistry.CertificateSuperseded(ID1, ID2, lab);
        vm.prank(lab);
        reg.supersede(ID1, ID2);

        CertificateRegistry.CertificateView memory old_ = reg.verify(H1);
        assertEq(uint8(old_.status), uint8(CertificateRegistry.Status.Superseded));
        assertEq(old_.supersededBy, ID2);
        assertEq(uint8(reg.verify(H2).status), uint8(CertificateRegistry.Status.Valid));
    }

    function test_SupersedeChain() public {
        bytes32 id3 = keccak256("CAL-2026-0003");
        _issue(lab, ID1, H1);
        _issue(lab, ID2, H2);
        _issue(lab, id3, sha256("three"));
        vm.startPrank(lab);
        reg.supersede(ID1, ID2);
        reg.supersede(ID2, id3);
        vm.stopPrank();
        assertEq(reg.getCertificate(ID1).supersededBy, ID2);
        assertEq(reg.getCertificate(ID2).supersededBy, id3);
    }

    function test_SupersedeCannotCreateCycle() public {
        _issue(lab, ID1, H1);
        _issue(lab, ID2, H2);
        vm.startPrank(lab);
        reg.supersede(ID1, ID2);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CannotSupersede.selector, ID2, ID1));
        reg.supersede(ID2, ID1);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CannotSupersede.selector, ID2, ID2));
        reg.supersede(ID2, ID2);
        vm.stopPrank();
    }

    function test_SupersedeRejections() public {
        _issue(lab, ID1, H1);
        _issue(otherLab, ID2, H2);
        bytes32 id3 = keccak256("CAL-2026-0003");

        vm.startPrank(lab);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.UnknownCertificate.selector, id3));
        reg.supersede(id3, ID1);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.UnknownCertificate.selector, id3));
        reg.supersede(ID1, id3);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.NotCertificateIssuer.selector, lab, otherLab)
        );
        reg.supersede(ID1, ID2);
        vm.stopPrank();

        vm.prank(otherLab);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.NotCertificateIssuer.selector, otherLab, lab)
        );
        reg.supersede(ID1, ID2);
    }

    function test_SupersedeRejectsRevokedAndAlreadySuperseded() public {
        bytes32 id3 = keccak256("CAL-2026-0003");
        _issue(lab, ID1, H1);
        _issue(lab, ID2, H2);
        _issue(lab, id3, sha256("three"));
        vm.startPrank(lab);
        reg.revoke(ID2, "x");
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CannotSupersede.selector, ID1, ID2));
        reg.supersede(ID1, ID2);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CannotSupersede.selector, ID2, id3));
        reg.supersede(ID2, id3);

        reg.supersede(ID1, id3);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.AlreadySuperseded.selector, ID1));
        reg.supersede(ID1, id3);
        vm.stopPrank();
    }

    function test_RevokedTakesPrecedenceOverSuperseded() public {
        _issue(lab, ID1, H1);
        _issue(lab, ID2, H2);
        vm.startPrank(lab);
        reg.supersede(ID1, ID2);
        reg.revoke(ID1, "found fraudulent");
        vm.stopPrank();
        assertEq(uint8(reg.verify(H1).status), uint8(CertificateRegistry.Status.Revoked));
    }

    // ------------------------------------------------------------------ attacker (fuzzed)

    modifier notPrivileged(address who) {
        vm.assume(who != admin && who != lab && who != otherLab && who != address(0));
        _;
    }

    function testFuzz_AttackerCannotIssue(address who, bytes32 id, bytes32 h) public notPrivileged(who) {
        vm.prank(who);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, issuerRole)
        );
        reg.issue(id, h, 0);
    }

    function testFuzz_AttackerCannotRevoke(address who) public notPrivileged(who) {
        _issue(lab, ID1, H1);
        vm.prank(who);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.NotCertificateIssuer.selector, who, lab));
        reg.revoke(ID1, "x");
    }

    function testFuzz_AttackerCannotSupersede(address who) public notPrivileged(who) {
        _issue(lab, ID1, H1);
        _issue(lab, ID2, H2);
        vm.prank(who);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, issuerRole)
        );
        reg.supersede(ID1, ID2);
    }

    function testFuzz_AttackerCannotManageIssuers(address who) public notPrivileged(who) {
        vm.startPrank(who);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, adminRole)
        );
        reg.addIssuer(who, "rogue");
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, adminRole)
        );
        reg.removeIssuer(lab);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, adminRole)
        );
        reg.revokeRole(issuerRole, lab);
        vm.stopPrank();
    }

    function testFuzz_IssuerCannotEscalate(bytes32 role) public {
        vm.prank(lab);
        vm.expectRevert();
        reg.grantRole(role, lab);
        vm.prank(lab);
        vm.expectRevert();
        reg.addIssuer(attacker, "accomplice");
    }

    // ------------------------------------------------------------------ properties (fuzzed)

    function testFuzz_IssueThenVerifyRoundTrip(bytes32 id, bytes32 h, uint40 ttl) public {
        vm.assume(id != bytes32(0) && h != bytes32(0));
        ttl = uint40(bound(ttl, 1, 200 * ONE_YEAR));
        uint40 exp = _in(ttl);
        vm.prank(lab);
        reg.issue(id, h, exp);

        CertificateRegistry.CertificateView memory v = reg.verify(h);
        assertEq(v.certId, id);
        assertEq(v.issuer, lab);
        assertEq(uint8(v.status), uint8(CertificateRegistry.Status.Valid));

        vm.warp(exp);
        assertEq(uint8(reg.verify(h).status), uint8(CertificateRegistry.Status.Expired));
    }

    function testFuzz_DifferentDocumentIsUnknown(bytes memory doc, bytes memory tampered) public {
        vm.assume(keccak256(doc) != keccak256(tampered));
        bytes32 good = sha256(doc);
        bytes32 bad = sha256(tampered);
        vm.prank(lab);
        reg.issue(ID1, good, 0);
        assertEq(uint8(reg.verify(bad).status), uint8(CertificateRegistry.Status.Unknown));
    }
}
