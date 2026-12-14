"""Verification links, QR codes and batch receipts handed out with each certificate.

The verification link carries its parameters in the URL fragment (after ``#``). Browsers do not
send the fragment to the web server, so the document hash never shows up in server logs.

A link only says which certificate to look up. It proves nothing about the paper or PDF it is
printed on: the verifier page asks for the file itself to confirm that its hash matches.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import quote

import qrcode
import qrcode.image.svg
from qrcode.image.pure import PyPNGImage

RECEIPT_VERSION = 1


@dataclass
class Receipt:
    certificate: str
    certId: str
    docHash: str
    registry: str
    chainId: int
    batchRoot: str | None = None
    proof: list[str] = field(default_factory=list)
    version: int = RECEIPT_VERSION

    def write(self, path: Path) -> None:
        path.write_text(json.dumps(asdict(self), indent=2) + "\n")

    @classmethod
    def read(cls, path: Path) -> Receipt:
        data = json.loads(Path(path).read_text())
        if data.get("version") != RECEIPT_VERSION:
            raise ValueError(f"unsupported receipt version {data.get('version')!r}")
        return cls(**data)


def verification_url(
    base: str, label: str, doc_hash: str, root: str | None = None, proof: list[str] | None = None
) -> str:
    parts = [f"id={quote(label, safe='')}", f"h={doc_hash}"]
    if root:
        parts.append(f"root={root}")
        parts.append("proof=" + ",".join(proof or []))
    sep = "&" if "#" in base else "#"
    return base + sep + "&".join(parts)


def write_qr(data: str, path: Path) -> None:
    """Write a QR code as PNG or SVG, chosen by the file extension."""
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=4)
    qr.add_data(data)
    qr.make(fit=True)
    suffix = path.suffix.lower()
    if suffix == ".svg":
        img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    elif suffix == ".png":
        img = qr.make_image(image_factory=PyPNGImage)
    else:
        raise ValueError("QR output must end in .png or .svg")
    with open(path, "wb") as f:
        img.save(f)
