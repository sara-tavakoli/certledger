// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {CertificateRegistry} from "../../src/CertificateRegistry.sol";

/// @notice Drives the registry with random sequences of legitimate and hostile calls.
contract RegistryHandler is Test {
    CertificateRegistry public immutable reg;
    address public immutable admin;
    address[] public issuers;
    address public immutable attacker = address(0xBAD);

    bytes32[] public ids;
    mapping(bytes32 => bytes32) public hashOf;
    mapping(bytes32 => bool) public everRevoked;
    mapping(bytes32 => bytes32) public everSupersededBy;
    uint256 public attackerSuccesses;
    uint256 public ghostIssued;
    uint256 public ghostRevoked;
    uint256 public ghostSuperseded;

    constructor(CertificateRegistry reg_, address admin_, address[] memory issuers_) {
        reg = reg_;
        admin = admin_;
        issuers = issuers_;
    }

    function idCount() external view returns (uint256) {
        return ids.length;
    }

    function _issuer(uint256 seed) internal view returns (address) {
        return issuers[seed % issuers.length];
    }

    function _known(uint256 seed) internal view returns (bytes32) {
        return ids[seed % ids.length];
    }

    function issue(uint256 issuerSeed, uint256 nonce, uint32 ttl) external {
        address who = _issuer(issuerSeed);
        if (!reg.hasRole(reg.ISSUER_ROLE(), who)) return;
        bytes32 id = keccak256(abi.encode("id", nonce));
        bytes32 h = sha256(abi.encode("doc", nonce));
        if (hashOf[id] != 0) return;
        vm.prank(who);
        reg.issue(id, h, ttl == 0 ? 0 : uint40(block.timestamp) + ttl);
        ids.push(id);
        hashOf[id] = h;
        ghostIssued++;
    }

    function revoke(uint256 seed) external {
        if (ids.length == 0) return;
        bytes32 id = _known(seed);
        CertificateRegistry.CertificateView memory v = reg.getCertificate(id);
        if (v.revokedAt != 0) return;
        address who = reg.hasRole(reg.ISSUER_ROLE(), v.issuer) && seed % 2 == 0 ? v.issuer : admin;
        vm.prank(who);
        reg.revoke(id, "invariant");
        everRevoked[id] = true;
        ghostRevoked++;
    }

    function supersede(uint256 a, uint256 b) external {
        if (ids.length < 2) return;
        bytes32 oldId = _known(a);
        bytes32 newId = _known(b);
        CertificateRegistry.CertificateView memory o = reg.getCertificate(oldId);
        CertificateRegistry.CertificateView memory n = reg.getCertificate(newId);
        bool ok = oldId != newId && o.issuer == n.issuer && o.supersededBy == 0 && n.supersededBy == 0
            && o.revokedAt == 0 && n.revokedAt == 0 && reg.hasRole(reg.ISSUER_ROLE(), o.issuer);
        if (!ok) return;
        vm.prank(o.issuer);
        reg.supersede(oldId, newId);
        everSupersededBy[oldId] = newId;
        ghostSuperseded++;
    }

    function toggleIssuer(uint256 seed) external {
        address who = _issuer(seed);
        bool active = reg.hasRole(reg.ISSUER_ROLE(), who);
        vm.prank(admin);
        if (active) reg.removeIssuer(who);
        else reg.addIssuer(who, "re-accredited");
    }

    function warp(uint32 secs) external {
        vm.warp(block.timestamp + secs);
    }

    /// Hostile calls must always fail. A success would be counted and break the invariant.
    function attack(uint256 seed, bytes32 id, bytes32 h) external {
        if (ids.length > 0 && seed % 2 == 0) id = _known(seed);
        vm.startPrank(attacker);
        (bool s1,) = address(reg).call(abi.encodeCall(reg.issue, (id, h, 0)));
        (bool s2,) = address(reg).call(abi.encodeCall(reg.revoke, (id, "attack")));
        (bool s3,) = address(reg).call(abi.encodeCall(reg.supersede, (id, h)));
        (bool s4,) = address(reg).call(abi.encodeCall(reg.addIssuer, (attacker, "rogue")));
        (bool s5,) = address(reg).call(abi.encodeCall(reg.issueBatch, (h, 1, 0)));
        vm.stopPrank();
        if (s1 || s2 || s3 || s4 || s5) attackerSuccesses++;
    }
}

contract RegistryInvariantTest is Test {
    CertificateRegistry internal reg;
    RegistryHandler internal handler;
    address internal admin = makeAddr("admin");

    function setUp() public {
        vm.warp(1_767_225_600);
        reg = new CertificateRegistry(admin, 1 days);
        address[] memory issuers = new address[](3);
        issuers[0] = makeAddr("labA");
        issuers[1] = makeAddr("labB");
        issuers[2] = makeAddr("labC");
        vm.startPrank(admin);
        for (uint256 i; i < issuers.length; ++i) {
            reg.addIssuer(issuers[i], "lab");
        }
        vm.stopPrank();
        handler = new RegistryHandler(reg, admin, issuers);
        targetContract(address(handler));
    }

    /// Hash lookup and ID lookup always describe the same certificate.
    function invariant_HashAndIdAgree() public view {
        uint256 n = handler.idCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = handler.ids(i);
            CertificateRegistry.CertificateView memory byHash = reg.verify(handler.hashOf(id));
            assertEq(byHash.certId, id);
            assertEq(byHash.docHash, handler.hashOf(id));
            assertTrue(byHash.status != CertificateRegistry.Status.Unknown);
        }
    }

    /// Revocation is permanent, and supersession links are never rewritten.
    function invariant_RevocationAndSupersessionAreFinal() public view {
        uint256 n = handler.idCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = handler.ids(i);
            CertificateRegistry.CertificateView memory v = reg.getCertificate(id);
            if (handler.everRevoked(id)) {
                assertGt(v.revokedAt, 0);
                assertEq(uint8(v.status), uint8(CertificateRegistry.Status.Revoked));
            }
            assertEq(v.supersededBy, handler.everSupersededBy(id));
        }
    }

    /// Following supersededBy links always terminates (no cycles) within the number of certificates.
    function invariant_SupersessionChainsAreAcyclic() public view {
        uint256 n = handler.idCount();
        for (uint256 i; i < n; ++i) {
            bytes32 cur = handler.ids(i);
            uint256 steps;
            while (cur != bytes32(0)) {
                cur = reg.getCertificate(cur).supersededBy;
                assertLe(++steps, n);
            }
        }
    }

    function invariant_AttackerNeverSucceeds() public view {
        assertEq(handler.attackerSuccesses(), 0);
        assertFalse(reg.hasRole(reg.ISSUER_ROLE(), handler.attacker()));
    }

    /// Reports how much real state each run built, so a silently idle handler is visible with -vv.
    function afterInvariant() public view {
        console.log("issued", handler.ghostIssued());
        console.log("revoked", handler.ghostRevoked());
        console.log("superseded", handler.ghostSuperseded());
    }

    function invariant_AdminUnchanged() public view {
        assertEq(reg.defaultAdmin(), admin);
    }
}
