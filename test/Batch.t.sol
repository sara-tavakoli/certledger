// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {MerkleBuilder} from "./utils/MerkleBuilder.sol";

contract BatchTest is Test {
    CertificateRegistry internal reg;
    address internal admin = makeAddr("admin");
    address internal lab = makeAddr("lab");
    address internal otherLab = makeAddr("otherLab");

    uint256 internal constant N = 10;
    bytes32[] internal ids;
    bytes32[] internal hashes;
    bytes32[] internal leaves;
    bytes32 internal root;

    function setUp() public {
        vm.warp(1_767_225_600);
        reg = new CertificateRegistry(admin, 0);
        vm.startPrank(admin);
        reg.addIssuer(lab, "Example Calibration Lab");
        reg.addIssuer(otherLab, "Other Lab");
        vm.stopPrank();

        for (uint256 i; i < N; ++i) {
            ids.push(keccak256(abi.encodePacked("DCC-", vm.toString(i))));
            hashes.push(sha256(abi.encodePacked("dcc document ", i)));
            leaves.push(reg.batchLeaf(ids[i], hashes[i]));
        }
        root = MerkleBuilder.root(leaves);
    }

    function _issueBatch() internal {
        vm.prank(lab);
        reg.issueBatch(root, uint32(N), uint40(block.timestamp + 365 days));
    }

    function test_LeafEncodingIsDoubleHashed() public view {
        bytes32 inner = keccak256(abi.encode(ids[0], hashes[0]));
        assertEq(reg.batchLeaf(ids[0], hashes[0]), keccak256(abi.encodePacked(inner)));
    }

    function test_IssueBatchStoresAndEmits() public {
        uint40 exp = uint40(block.timestamp + 365 days);
        vm.expectEmit(address(reg));
        emit CertificateRegistry.BatchIssued(root, lab, uint32(N), exp);
        vm.prank(lab);
        reg.issueBatch(root, uint32(N), exp);

        CertificateRegistry.Batch memory b = reg.getBatch(root);
        assertEq(b.issuer, lab);
        assertEq(b.count, N);
        assertEq(b.expiresAt, exp);
        assertEq(b.issuedAt, block.timestamp);
    }

    function test_EveryEntryVerifies() public {
        _issueBatch();
        for (uint256 i; i < N; ++i) {
            CertificateRegistry.CertificateView memory v =
                reg.verifyBatchEntry(root, ids[i], hashes[i], MerkleBuilder.proof(leaves, i));
            assertEq(uint8(v.status), uint8(CertificateRegistry.Status.Valid));
            assertEq(v.issuer, lab);
            assertEq(v.certId, ids[i]);
            assertTrue(v.issuerActive);
        }
    }

    function test_WrongDocumentWrongIdOrWrongProofIsUnknown() public {
        _issueBatch();
        bytes32[] memory p = MerkleBuilder.proof(leaves, 3);
        assertEq(uint8(reg.verifyBatchEntry(root, ids[3], sha256("forged"), p).status), 0);
        assertEq(uint8(reg.verifyBatchEntry(root, ids[4], hashes[3], p).status), 0);
        assertEq(
            uint8(reg.verifyBatchEntry(root, ids[3], hashes[3], MerkleBuilder.proof(leaves, 4)).status), 0
        );
        assertEq(uint8(reg.verifyBatchEntry(keccak256("other root"), ids[3], hashes[3], p).status), 0);
    }

    function test_InnerNodeCannotBePassedOffAsLeaf() public {
        _issueBatch();
        // The first inner node is hash(leaf0, leaf1). Without double hashing an attacker could present
        // its two children as (certId, docHash) and prove it with the rest of the path.
        bytes32[] memory p = MerkleBuilder.proof(leaves, 0);
        bytes32[] memory rest = new bytes32[](p.length - 1);
        for (uint256 i = 1; i < p.length; ++i) {
            rest[i - 1] = p[i];
        }
        (bytes32 a, bytes32 b) = leaves[0] < leaves[1] ? (leaves[0], leaves[1]) : (leaves[1], leaves[0]);
        assertEq(uint8(reg.verifyBatchEntry(root, a, b, rest).status), 0);
    }

    function test_BatchExpires() public {
        _issueBatch();
        vm.warp(block.timestamp + 365 days);
        bytes32[] memory p = MerkleBuilder.proof(leaves, 0);
        assertEq(
            uint8(reg.verifyBatchEntry(root, ids[0], hashes[0], p).status),
            uint8(CertificateRegistry.Status.Expired)
        );
    }

    function test_RevokeSingleEntry() public {
        _issueBatch();
        vm.expectEmit(address(reg));
        emit CertificateRegistry.BatchEntryRevoked(root, ids[2], lab, "typo in serial number");
        vm.prank(lab);
        reg.revokeBatchEntry(root, ids[2], "typo in serial number");

        assertEq(
            uint8(reg.verifyBatchEntry(root, ids[2], hashes[2], MerkleBuilder.proof(leaves, 2)).status),
            uint8(CertificateRegistry.Status.Revoked)
        );
        assertEq(
            uint8(reg.verifyBatchEntry(root, ids[3], hashes[3], MerkleBuilder.proof(leaves, 3)).status),
            uint8(CertificateRegistry.Status.Valid)
        );

        vm.prank(lab);
        vm.expectRevert(CertificateRegistry.AlreadyRevoked.selector);
        reg.revokeBatchEntry(root, ids[2], "again");
    }

    function test_RevokeWholeBatch() public {
        _issueBatch();
        vm.prank(admin);
        reg.revokeBatch(root, "issuer key compromised");
        for (uint256 i; i < N; ++i) {
            CertificateRegistry.CertificateView memory v =
                reg.verifyBatchEntry(root, ids[i], hashes[i], MerkleBuilder.proof(leaves, i));
            assertEq(uint8(v.status), uint8(CertificateRegistry.Status.Revoked));
            assertEq(v.revokedAt, block.timestamp);
        }
        vm.prank(lab);
        vm.expectRevert(CertificateRegistry.AlreadyRevoked.selector);
        reg.revokeBatch(root, "again");
    }

    function test_BatchRejections() public {
        vm.startPrank(lab);
        vm.expectRevert(CertificateRegistry.ZeroValue.selector);
        reg.issueBatch(bytes32(0), 1, 0);
        vm.expectRevert(CertificateRegistry.ZeroValue.selector);
        reg.issueBatch(root, 0, 0);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.ExpiryInPast.selector, uint40(block.timestamp))
        );
        reg.issueBatch(root, 1, uint40(block.timestamp));
        reg.issueBatch(root, 1, 0);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.BatchExists.selector, root));
        reg.issueBatch(root, 1, 0);
        vm.expectRevert(CertificateRegistry.ZeroValue.selector);
        reg.revokeBatchEntry(root, bytes32(0), "x");
        bytes32 nope = keccak256("nope");
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.UnknownBatch.selector, nope));
        reg.revokeBatch(nope, "x");
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.UnknownBatch.selector, nope));
        reg.revokeBatchEntry(nope, ids[0], "x");
        vm.stopPrank();
    }

    function test_OnlyBatchIssuerOrAdminCanRevoke() public {
        _issueBatch();
        vm.startPrank(otherLab);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.NotCertificateIssuer.selector, otherLab, lab)
        );
        reg.revokeBatch(root, "x");
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.NotCertificateIssuer.selector, otherLab, lab)
        );
        reg.revokeBatchEntry(root, ids[0], "x");
        vm.stopPrank();
    }

    function testFuzz_AttackerCannotIssueBatch(address who, bytes32 r) public {
        vm.assume(who != lab && who != otherLab && who != admin);
        bytes32 issuerRole = reg.ISSUER_ROLE();
        vm.prank(who);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, issuerRole)
        );
        reg.issueBatch(r, 1, 0);
    }

    /// Any tree size from 1 to 300 leaves: every proof produced by the reference builder verifies
    /// on chain, and a proof never verifies a neighbouring entry.
    function testFuzz_ArbitraryTreeSizes(uint256 n, uint256 pick, bytes32 salt) public {
        n = bound(n, 1, 300);
        pick = bound(pick, 0, n - 1);
        bytes32[] memory ls = new bytes32[](n);
        bytes32[] memory is_ = new bytes32[](n);
        bytes32[] memory hs = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            is_[i] = keccak256(abi.encode(salt, "id", i));
            hs[i] = keccak256(abi.encode(salt, "doc", i));
            ls[i] = reg.batchLeaf(is_[i], hs[i]);
        }
        bytes32 r = MerkleBuilder.root(ls);
        vm.prank(lab);
        reg.issueBatch(r, uint32(n), 0);

        bytes32[] memory p = MerkleBuilder.proof(ls, pick);
        assertEq(uint8(reg.verifyBatchEntry(r, is_[pick], hs[pick], p).status), 1);
        if (n > 1) {
            uint256 other = (pick + 1) % n;
            assertEq(uint8(reg.verifyBatchEntry(r, is_[other], hs[other], p).status), 0);
        }
    }
}
