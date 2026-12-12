import hashlib
import json
from pathlib import Path


def test_vendored_axe_runtime_license_and_hashes_match_download() -> None:
    root = Path(__file__).parent / "browser"
    provenance = json.loads((root / "axe-provenance.json").read_text())
    vendor = root / "vendor"
    assert provenance["version"] == "4.11.1"
    assert provenance["license"] == "MPL-2.0", "Upstream axe-core uses MPL, not MIT"
    expected_hashes = {
        "source_sha256": "7c9cc97f5d0c1680368b1bf21e1f9f1af3ee56ae895e6f887613157da2809d86",
        "third_party_notice_sha256": (
            "4f8563870d0fca38bbc3e00b6f670cb7fa9f380ba9f26a7f7d1184a6b18b1653"
        ),
    }
    for field, expected in expected_hashes.items():
        assert provenance[field] == expected, f"Independently verify upstream {field}"
        filename = "axe.js" if field == "source_sha256" else "LICENSE-3RD-PARTY.txt"
        assert hashlib.sha256((vendor / filename).read_bytes()).hexdigest() == expected
    assert hashlib.sha256((vendor / "axe.min.js").read_bytes()).hexdigest() == provenance[
        "runtime_sha256"
    ]
    assert hashlib.sha256((vendor / "LICENSE-axe").read_bytes()).hexdigest() == provenance[
        "license_sha256"
    ]
    assert "Mozilla Public License, version 2.0" in (vendor / "LICENSE-axe").read_text()
