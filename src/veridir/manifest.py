from pathlib import Path
from typing import Any

from pydantic import Field, ValidationError

from veridir.errors import VeridirError
from veridir.models import CaseBundle, StrictModel
from veridir.strict_json import loads_value


class RequiredSource(StrictModel):
    source_id: int = Field(gt=0)
    host_scope: str | None = None


class CaseManifest(StrictModel):
    schema_version: str = Field(alias="schema", pattern=r"^veridir\.case/1$")
    case_id: str = Field(min_length=1)
    required_sources: list[RequiredSource] = Field(min_length=1)
    hosts: list[str]
    collection_scope: dict[str, Any]
    questions: list[str]
    version: int = Field(ge=1)
    case_db_sha256: str | None = None
    audit_sha256: str | None = None
    evidence_roots: list[Path] = Field(default_factory=list)


def load_manifest(path: Path | None) -> CaseManifest | None:
    if path is None:
        return None
    try:
        return CaseManifest.model_validate(loads_value(path.read_text(encoding="utf-8")))
    except (OSError, ValidationError, VeridirError) as exc:
        raise VeridirError("MANIFEST_SCHEMA_ERROR", "Invalid case coverage manifest") from exc


def bind_manifest(manifest: CaseManifest | None, bundle: CaseBundle) -> CaseManifest | None:
    if manifest is None:
        return None
    required = [item.source_id for item in manifest.required_sources]
    if len(required) != len(set(required)) or len(set(manifest.hosts)) != len(manifest.hosts):
        raise VeridirError("MANIFEST_SCHEMA_ERROR", "Duplicate required source or host")
    for item in manifest.required_sources:
        source = bundle.sources.get(item.source_id)
        if source is None:
            continue
        source.host_scope = item.host_scope
        source.original_host_id = item.host_scope
    return manifest
