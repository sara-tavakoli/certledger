import json
import shutil
import subprocess
from pathlib import Path

import pytest

from certledger.registry import load_artifact

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_packaged_abi_matches_compiled_contract():
    abi = json.loads(
        subprocess.check_output(
            ["forge", "inspect", "CertificateRegistry", "abi", "--json"], cwd=ROOT
        )
    )
    assert load_artifact()["abi"] == abi, "run scripts/export-abi.sh"


def test_web_abi_matches_package():
    text = (ROOT / "web/js/abi.js").read_text()
    body = text.split("export const REGISTRY_ABI = ", 1)[1].rstrip().rstrip(";")
    assert json.loads(body) == load_artifact()["abi"], "run scripts/export-abi.sh"
