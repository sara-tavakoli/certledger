import json
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from eth_account import Account
from web3 import Web3

from certledger.registry import Registry

# Anvil's well-known development keys (public; never use them on a real network).
ANVIL_KEYS = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def anvil_url():
    exe = shutil.which("anvil") or str(Path.home() / ".foundry/bin/anvil")
    if not Path(exe).exists():
        pytest.skip("anvil not installed")
    port = _free_port()
    proc = subprocess.Popen([exe, "--port", str(port), "--silent"])
    url = f"http://127.0.0.1:{port}"
    w3 = Web3(Web3.HTTPProvider(url))
    for _ in range(100):
        if w3.is_connected():
            break
        time.sleep(0.05)
    else:
        proc.kill()
        raise RuntimeError("anvil did not start")
    yield url
    proc.terminate()
    proc.wait(timeout=5)


@pytest.fixture
def chain(anvil_url, tmp_path):
    """A freshly deployed registry with two accredited labs."""
    w3 = Web3(Web3.HTTPProvider(anvil_url))
    admin, lab, other, outsider = (Account.from_key(k) for k in ANVIL_KEYS)
    reg = Registry.deploy(w3, admin, admin.address, 0)
    reg.add_issuer(lab.address, "Example Calibration Lab")
    reg.add_issuer(other.address, "Other Lab")
    (tmp_path / "deployments").mkdir()
    (tmp_path / "deployments" / f"{w3.eth.chain_id}.json").write_text(
        json.dumps({"registry": reg.address})
    )
    return {
        "w3": w3,
        "url": anvil_url,
        "reg": reg,
        "admin": admin,
        "lab": lab,
        "other": other,
        "outsider": outsider,
        "dir": tmp_path,
    }
