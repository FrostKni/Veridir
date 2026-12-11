import hashlib
import json
from pathlib import Path


def test_vendored_axe_runtime_license_and_hashes_match_download() -> None:
    root = Path(__file__).parent / "browser"
    provenance = json.loads((root / "axe-provenance.json").read_text())
    vendor = root / "vendor"
    assert provenance["version"] == "4.11.1"
    assert provenance["license"] == "MPL-2.0", "Upstream axe-core uses MPL, not MIT"
    assert hashlib.sha256((vendor / "axe.min.js").read_bytes()).hexdigest() == provenance[
        "runtime_sha256"
    ]
    assert hashlib.sha256((vendor / "LICENSE-axe").read_bytes()).hexdigest() == provenance[
        "license_sha256"
    ]
    assert "Mozilla Public License, version 2.0" in (vendor / "LICENSE-axe").read_text()
