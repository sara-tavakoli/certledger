#!/usr/bin/env python3
"""Generate the fictional demo certificates in demo/samples/ (standard library only).

The output is deterministic, so the committed files and their hashes stay stable. Every document is
marked as a sample. The organisations named are invented.
"""

from __future__ import annotations

from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "demo" / "samples"

LAB = "Example Calibration Laboratory (fictional)"
BODY = "Example Certification Body (fictional)"


def pdf(lines: list[tuple[int, int, int, str]]) -> bytes:
    """A one-page PDF. Each line is (x, y, font size, text); text must be Latin-1."""

    def esc(t: str) -> str:
        return t.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    ops = ["0.08 0.24 0.22 rg", "40 770 515 3 re f", "0 0 0 rg"]
    for x, y, size, text in lines:
        ops.append(f"BT /F1 {size} Tf {x} {y} Td ({esc(text)}) Tj ET")
    ops += [
        "0.85 0.2 0.15 rg",
        "BT /F1 9 Tf 40 40 Td (SAMPLE DOCUMENT - FOR DEMONSTRATION ONLY - "
        "NOT A REAL CERTIFICATE) Tj ET",
    ]
    stream = "\n".join(ops).encode("latin-1")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> "
        b"/Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return bytes(out)


def calibration_cert(
    number: str,
    issued: str,
    instrument: str,
    serial: str,
    results: list[tuple[str, str, str]],
    note: str = "",
) -> bytes:
    lines = [
        (40, 790, 10, LAB),
        (40, 735, 20, "Calibration Certificate"),
        (40, 712, 12, f"Certificate No. {number}"),
        (40, 680, 10, f"Date of issue: {issued}"),
        (40, 664, 10, f"Instrument: {instrument}"),
        (40, 648, 10, f"Serial number: {serial}"),
        (40, 632, 10, "Customer: Example Manufacturing Pty Ltd (fictional)"),
        (40, 600, 11, "Results"),
        (40, 582, 9, "Nominal value"),
        (200, 582, 9, "Measured value"),
        (360, 582, 9, "Expanded uncertainty (k=2)"),
    ]
    y = 564
    for nominal, measured, unc in results:
        lines += [(40, y, 10, nominal), (200, y, 10, measured), (360, y, 10, unc)]
        y -= 16
    y -= 16
    lines.append(
        (40, y, 9, "Traceable to national measurement standards. Ambient 20.0 C +/- 0.5 C.")
    )
    if note:
        lines.append((40, y - 16, 9, note))
    lines.append((40, 120, 10, "Authorised signatory: J. Example, Laboratory Manager"))
    return pdf(lines)


def management_cert(number: str, issued: str, valid_to: str) -> bytes:
    return pdf(
        [
            (40, 790, 10, BODY),
            (40, 735, 20, "Certificate of Conformity"),
            (40, 712, 12, f"Certificate No. {number}"),
            (40, 680, 10, "This certifies that the quality management system of"),
            (40, 664, 11, "Example Instruments Ltd (fictional)"),
            (
                40,
                648,
                10,
                "has been assessed and found to conform to the requirements of ISO 9001:2015.",
            ),
            (40, 616, 10, f"Date of issue: {issued}"),
            (40, 600, 10, f"Valid until: {valid_to}"),
            (40, 120, 10, "Authorised signatory: A. Example, Certification Manager"),
        ]
    )


def dcc(number: str, serial: str, value: str) -> bytes:
    # Shaped like a PTB Digital Calibration Certificate, heavily simplified.
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!-- SAMPLE DOCUMENT - FOR DEMONSTRATION ONLY - NOT A REAL CERTIFICATE -->
<dcc:digitalCalibrationCertificate xmlns:dcc="https://ptb.de/dcc" xmlns:si="https://ptb.de/si" schemaVersion="3.2.1">
  <dcc:administrativeData>
    <dcc:coreData>
      <dcc:uniqueIdentifier>{number}</dcc:uniqueIdentifier>
      <dcc:beginPerformanceDate>2026-11-30</dcc:beginPerformanceDate>
      <dcc:endPerformanceDate>2026-11-30</dcc:endPerformanceDate>
    </dcc:coreData>
    <dcc:calibrationLaboratory><dcc:name>{LAB}</dcc:name></dcc:calibrationLaboratory>
    <dcc:items><dcc:item><dcc:name>Platinum resistance thermometer</dcc:name>
      <dcc:identifications><dcc:identification><dcc:value>{serial}</dcc:value></dcc:identification></dcc:identifications>
    </dcc:item></dcc:items>
  </dcc:administrativeData>
  <dcc:measurementResults><dcc:measurementResult><dcc:results><dcc:result>
    <dcc:name>Temperature deviation at 100 C</dcc:name>
    <si:real><si:value>{value}</si:value><si:unit>\\kelvin</si:unit>
      <si:expandedUnc><si:uncertainty>0.012</si:uncertainty><si:coverageFactor>2</si:coverageFactor></si:expandedUnc>
    </si:real>
  </dcc:result></dcc:results></dcc:measurementResult></dcc:measurementResults>
</dcc:digitalCalibrationCertificate>
""".encode()


CALIPER = [
    ("0.000 mm", "0.000 mm", "0.010 mm"),
    ("50.000 mm", "50.004 mm", "0.012 mm"),
    ("100.000 mm", "100.006 mm", "0.014 mm"),
    ("150.000 mm", "150.009 mm", "0.016 mm"),
]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "dcc").mkdir(exist_ok=True)
    files = {
        "CAL-2026-0001.pdf": calibration_cert(
            "CAL-2026-0001", "2026-12-01", "Digital caliper 0-150 mm", "DC-48213", CALIPER
        ),
        # Same certificate with one measured value edited: its fingerprint no longer matches.
        "CAL-2026-0001-edited.pdf": calibration_cert(
            "CAL-2026-0001",
            "2026-12-01",
            "Digital caliper 0-150 mm",
            "DC-48213",
            [CALIPER[0], ("50.000 mm", "50.001 mm", "0.012 mm"), *CALIPER[2:]],
        ),
        "CAL-2026-0002.pdf": calibration_cert(
            "CAL-2026-0002",
            "2026-12-02",
            "Pressure gauge 0-10 bar",
            "PG-1177",
            [("2.000 bar", "2.003 bar", "0.008 bar"), ("8.000 bar", "8.011 bar", "0.010 bar")],
        ),
        "CAL-2026-0003.pdf": calibration_cert(
            "CAL-2026-0003",
            "2026-12-03",
            "Torque wrench 20-100 N m",
            "TW-0391",
            [("20.0 N m", "20.4 N m", "0.2 N m"), ("100.0 N m", "101.8 N m", "0.6 N m")],
        ),
        "CAL-2026-0003-R1.pdf": calibration_cert(
            "CAL-2026-0003-R1",
            "2026-12-05",
            "Torque wrench 20-100 N m",
            "TW-0391",
            [("20.0 N m", "20.4 N m", "0.2 N m"), ("100.0 N m", "100.8 N m", "0.6 N m")],
            note="Replaces CAL-2026-0003, which contained a transcription error at 100 N m.",
        ),
        "CERT-QMS-0042.pdf": management_cert("CERT-QMS-0042", "2023-12-10", "2026-12-09"),
    }
    for i in range(1, 9):
        files[f"dcc/DCC-2026-01{i:02d}.xml"] = dcc(
            f"DCC-2026-01{i:02d}", f"PRT-{7000 + i}", f"{0.010 + i / 1000:.3f}"
        )
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    print(f"wrote {len(files)} files to {OUT}")


if __name__ == "__main__":
    main()
