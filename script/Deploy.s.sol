// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";

/// @notice Deploys CertificateRegistry and records the address in deployments/<chainId>.json.
///
/// Environment:
///   REGISTRY_ADMIN        accreditation authority (default: the broadcasting account)
///   ADMIN_DELAY_SECONDS   delay on admin transfers (default: 3 days; 0 on a local chain)
///   INITIAL_ISSUER        optional issuer to accredit straight away (only if the admin broadcasts)
///   INITIAL_ISSUER_NAME   display name for INITIAL_ISSUER
///
/// Local:   forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast \
///            --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
/// Sepolia: forge script script/Deploy.s.sol --rpc-url $SEPOLIA_RPC_URL --broadcast \
///            --account deployer --verify --etherscan-api-key $ETHERSCAN_API_KEY
contract Deploy is Script {
    function run() external returns (CertificateRegistry reg) {
        // With --private-key or --account, forge sets msg.sender to the broadcasting account.
        address sender = msg.sender;
        address admin = vm.envOr("REGISTRY_ADMIN", sender);
        uint48 delay = uint48(vm.envOr("ADMIN_DELAY_SECONDS", block.chainid == 31337 ? 0 : uint256(3 days)));
        address issuer = vm.envOr("INITIAL_ISSUER", address(0));
        string memory issuerName = vm.envOr("INITIAL_ISSUER_NAME", string("Initial issuer"));

        vm.startBroadcast();
        reg = new CertificateRegistry(admin, delay);
        if (issuer != address(0) && admin == sender) reg.addIssuer(issuer, issuerName);
        vm.stopBroadcast();

        string memory obj = "deployment";
        vm.serializeUint(obj, "chainId", block.chainid);
        vm.serializeAddress(obj, "admin", admin);
        vm.serializeUint(obj, "adminDelay", delay);
        vm.serializeUint(obj, "deployBlock", block.number);
        string memory json = vm.serializeAddress(obj, "registry", address(reg));
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), ".json"));

        console.log("CertificateRegistry deployed at", address(reg));
        console.log("admin", admin, "delay (s)", delay);
    }
}
