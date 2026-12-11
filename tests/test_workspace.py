import hashlib
import json
import os
import sqlite3
from pathlib import Path

import pytest

from tests.fixture_case import QUOTE, build_tiny_case
from veridir.errors import VeridirError
from veridir.report import build_workspace_report
from veridir.workspace import SnapshotRef, Workspace


def _without_source_digests(path: Path) -> None:
    value = json.loads(path.read_text())
    value["case_db_sha256"] = None
    value["audit_sha256"] = None
    path.write_text(json.dumps(value) + "\n")


def test_snapshot_registration_preserves_wal_and_replays_after_source_change(
    tmp_path: Path,
) -> None:
    paths = build_tiny_case(tmp_path / "source")
    _without_source_digests(paths["manifest"])
    marker = "live-only-uncheckpointed-wal-record"
    original = {path: path.read_bytes() for path in paths.values()}
    source = sqlite3.connect(paths["case"])
    source.execute("PRAGMA journal_mode=WAL")
    source.execute("PRAGMA wal_autocheckpoint=0")
    source.execute("BEGIN IMMEDIATE")
    source.execute("INSERT INTO windows VALUES (4, 1, 4, 4, NULL, ?)", (marker,))
    source.execute("UPDATE sources SET line_count=line_count+1 WHERE source_id=1")
    source.commit()
    texts = [row[0] for row in source.execute("SELECT raw_text FROM windows WHERE source_id=1")]
    source.execute(
        "UPDATE sources SET windows_hash=? WHERE source_id=1",
        (hashlib.blake2b("".join(texts).encode()).hexdigest(),),
    )
    source.commit()
    assert not paths["case"].read_bytes().endswith(marker.encode())
    assert marker.encode() in Path(str(paths["case"]) + "-wal").read_bytes()
    source.close()
    with sqlite3.connect(paths["case"]) as normalized:
        normalized.execute("PRAGMA journal_mode=DELETE")
    original = {path: path.read_bytes() for path in paths.values()}

    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    registration = workspace.register_case(
        "first", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
    )
    ref = SnapshotRef(**registration.model_dump())
    assert {path: paths[path].read_bytes() for path in ("audit", "claims", "manifest")} == {
        path: original[paths[path]] for path in ("audit", "claims", "manifest")
    }
    assert (
        sqlite3.connect(paths["case"])
        .execute("SELECT raw_text FROM windows WHERE window_id=4")
        .fetchone()[0]
        == marker
    )
    assert (tmp_path / "home" / "control.lock").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "home").stat().st_mode & 0o777 == 0o700
    paths["case"].write_bytes(b"replacement must never be read")
    with workspace.open_snapshot(ref) as context:
        assert context.bundle.window(4, 1).raw_text == marker
        assert (
            next(
                item
                for item in build_workspace_report(
                    workspace, ref, counterfactual=False, run_id="grounded-wal"
                ).data["claims"]
                if item["reasons"] == ["exact_match"]
            )["verdict"]
            == "grounded"
        )
        assert (
            context.manifest_hash
            == hashlib.sha256(
                (
                    tmp_path
                    / "home"
                    / "snapshots"
                    / str(ref.case_id)
                    / ref.snapshot_id.removeprefix("sha256:")
                    / "portable-manifest.json"
                ).read_bytes()
            ).hexdigest()
        )
        assert context.bundle.window(1, 1).raw_text == QUOTE
    with sqlite3.connect(
        tmp_path
        / "home"
        / "snapshots"
        / str(ref.case_id)
        / ref.snapshot_id.removeprefix("sha256:")
        / "case.db"
    ) as archived:
        assert archived.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    submitted = build_workspace_report(workspace, ref, counterfactual=False, run_id="run-1")
    assert submitted.status == 1
    assert list((tmp_path / "home" / "tmp").iterdir()) == []


def _register(
    tmp_path: Path, label: str = "case", *, optional: bool = True
) -> tuple[Workspace, SnapshotRef, Path]:
    paths = build_tiny_case(tmp_path / "source")
    _without_source_digests(paths["manifest"])
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    result = workspace.register_case(
        label,
        paths["case"],
        paths["audit"],
        paths["claims"] if optional else None,
        paths["manifest"] if optional else None,
    )
    ref = SnapshotRef(**result.model_dump())
    path = workspace.root / "snapshots" / str(ref.case_id) / ref.snapshot_id.removeprefix("sha256:")
    return workspace, ref, path


def test_live_wal_capture_succeeds_or_fails_without_source_mutation(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    _without_source_digests(paths["manifest"])
    writer = sqlite3.connect(paths["case"])
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("PRAGMA wal_autocheckpoint=0")
    writer.execute("UPDATE sources SET line_count=4 WHERE source_id=1")
    writer.execute("INSERT INTO windows VALUES (4,1,4,4,NULL,'only-wal')")
    writer.commit()
    original = {path: path.read_bytes() for path in paths.values()}
    sidecars = {
        suffix: Path(str(paths["case"]) + suffix).read_bytes() for suffix in ("-wal", "-shm")
    }
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    try:
        result = workspace.register_case(
            "live", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    except VeridirError as error:
        assert error.code in {"SNAPSHOT_CAPTURE_UNAVAILABLE", "INPUT_CHANGED"}
        assert list((workspace.root / "tmp").iterdir()) == []
    else:
        with workspace.open_snapshot(SnapshotRef(**result.model_dump())) as context:
            assert context.bundle.window(4, 1).raw_text == "only-wal"
    assert {path: path.read_bytes() for path in paths.values()} == original
    assert {
        suffix: Path(str(paths["case"]) + suffix).read_bytes() for suffix in sidecars
    } == sidecars
    writer.close()


@pytest.mark.parametrize(
    "name",
    [
        "case.db",
        "audit.jsonl",
        "claims.json",
        "manifest.json",
        "portable-manifest.json",
        "input.json",
    ],
)
def test_vault_artifact_byte_edit_fails_closed(tmp_path: Path, name: str) -> None:
    workspace, ref, path = _register(tmp_path)
    (path / name).write_bytes((path / name).read_bytes() + b"tamper")
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        workspace.assert_snapshot_current(ref)
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        with workspace.open_snapshot(ref):
            pass


def test_vault_mutation_and_cross_case_access_fail_closed(tmp_path: Path) -> None:
    workspace, first, first_path = _register(tmp_path, "one")
    second = workspace.register_case(
        "two",
        tmp_path / "source" / "tiny.db",
        tmp_path / "source" / "tiny.audit.jsonl",
        tmp_path / "source" / "tiny.claims.json",
        tmp_path / "source" / "tiny.manifest.json",
    )
    cross = SnapshotRef(case_id=second.case_id, snapshot_id=first.snapshot_id)
    cross_path = (
        workspace.root
        / "snapshots"
        / str(second.case_id)
        / first.snapshot_id.removeprefix("sha256:")
    )
    assert first.snapshot_id == second.snapshot_id
    assert cross_path.exists()
    with pytest.raises(VeridirError, match="SNAPSHOT_NOT_FOUND"):
        workspace.open_snapshot(
            SnapshotRef(case_id=second.case_id, snapshot_id="sha256:" + "0" * 64)
        ).__enter__()
    workspace.assert_snapshot_current(cross)
    assert (cross_path / "case.db").stat().st_ino != (first_path / "case.db").stat().st_ino
    (cross_path / "case.db").unlink()
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        workspace.open_snapshot(cross).__enter__()

    (first_path / "case.db-wal").write_bytes(b"rogue")
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        workspace.assert_snapshot_current(first)
    (first_path / "case.db-wal").unlink()
    (first_path / "input.json").rename(first_path.parent / "stolen.json")
    (first_path.parent).rename(first_path.parent.with_name("old"))
    replacement = first_path.parent.with_name("new")
    replacement.mkdir()
    replacement.rename(first_path.parent)
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        workspace.assert_snapshot_current(first)


def test_duplicate_registration_and_explicit_optional_absence(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    result = workspace.register_case("first", paths["case"], paths["audit"])
    with workspace.open_snapshot(SnapshotRef(**result.model_dump())) as context:
        assert context.manifest is None
        assert context.manifest_hash is None
        assert context.claims_bytes is None
    assert workspace.register_case("first", paths["case"], paths["audit"]) == result
    assert len(list((workspace.root / "snapshots" / str(result.case_id)).iterdir())) == 1


def test_failed_registration_cleans_only_new_private_artifacts(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    (tmp_path / "unrelated").write_bytes(b"keep")
    paths["claims"].write_text('{"claims":[{"predicate":"unknown"}]}')
    with pytest.raises(VeridirError, match="CLAIM_SCHEMA_ERROR"):
        workspace.register_case("bad", paths["case"], paths["audit"], paths["claims"])
    assert (tmp_path / "unrelated").read_bytes() == b"keep"
    assert list((workspace.root / "tmp").iterdir()) == []
    assert list((workspace.root / "snapshots").iterdir()) == []
    with workspace.store.connect() as connection:
        assert connection.execute("SELECT count(*) FROM cases").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM snapshots").fetchone()[0] == 0


def test_original_manifest_digest_binds_snapshot_not_portable(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    manifest = json.loads(paths["manifest"].read_text())
    manifest["case_db_sha256"] = "0" * 64
    paths["manifest"].write_text(json.dumps(manifest))
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    with pytest.raises(VeridirError, match="SNAPSHOT_MANIFEST_STALE"):
        workspace.register_case("stale", paths["case"], paths["audit"], manifest=paths["manifest"])
    assert list((workspace.root / "tmp").iterdir()) == []


@pytest.mark.parametrize("field", ["case", "audit", "claims", "manifest"])
def test_registration_rejects_symlink_directory_and_relative_inputs(
    tmp_path: Path, field: str
) -> None:
    paths = build_tiny_case(tmp_path / "source")
    _without_source_digests(paths["manifest"])
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    paths[field] = Path(os.path.relpath(paths[field]))
    with pytest.raises(VeridirError, match="INPUT_UNSAFE"):
        workspace.register_case(
            "relative", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    paths = build_tiny_case(tmp_path / "source-absolute")
    _without_source_digests(paths["manifest"])
    link = tmp_path / "link"
    link.symlink_to(paths[field])
    paths[field] = link
    with pytest.raises(VeridirError, match="INPUT_UNSAFE"):
        workspace.register_case(
            "symlink", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    paths = build_tiny_case(tmp_path / "source-directory")
    _without_source_digests(paths["manifest"])
    paths[field] = paths[field].parent
    with pytest.raises(VeridirError, match="INPUT_UNSAFE"):
        workspace.register_case(
            "directory", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )


def test_relative_workspace_and_operator_roots_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", classmethod(lambda _: tmp_path))
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(Path("relative-home"), operator_root=tmp_path)
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(tmp_path / "home", operator_root=Path("relative-operator"))
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(tmp_path / "home", operator_root=Path("."))


def test_control_root_permissions_symlink_and_fresh_lock(tmp_path: Path) -> None:
    link = tmp_path / "home-link"
    link.symlink_to(tmp_path / "real")
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(link, operator_root=tmp_path)
    root = tmp_path / "home"
    root.mkdir(mode=0o755)
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(root, operator_root=tmp_path)
    root.chmod(0o700)
    workspace = Workspace(root, operator_root=tmp_path)
    with pytest.raises(VeridirError, match="WORKSPACE_LOCKED"):
        Workspace(root, operator_root=tmp_path)
    workspace.close()
    second = Workspace(root, operator_root=tmp_path)
    second.close()


def test_concurrent_contexts_keep_composite_identity(tmp_path: Path) -> None:
    workspace, first, _ = _register(tmp_path, "one")
    second = workspace.register_case(
        "two", tmp_path / "source" / "tiny.db", tmp_path / "source" / "tiny.audit.jsonl"
    )
    other = SnapshotRef(**second.model_dump())
    with workspace.open_snapshot(first) as left, workspace.open_snapshot(other) as right:
        assert left.ref == first and right.ref == other
        assert left.claims_bytes is not None and right.claims_bytes is None
        assert left.manifest is not None and right.manifest is None
        assert left.bundle.window(1, 1).raw_text == QUOTE


def test_context_closes_on_success_and_exception(tmp_path: Path) -> None:
    workspace, ref, _ = _register(tmp_path)
    with workspace.open_snapshot(ref) as context:
        live = context.bundle
    with pytest.raises(sqlite3.ProgrammingError):
        live.connection.execute("SELECT 1")
    with pytest.raises(RuntimeError):
        with workspace.open_snapshot(ref) as context:
            live = context.bundle
            raise RuntimeError("consumer")
    with pytest.raises(sqlite3.ProgrammingError):
        live.connection.execute("SELECT 1")


def test_unknown_filesystem_probe_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "statvfs", lambda _path: (_ for _ in ()).throw(OSError("no probe")))
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(tmp_path / "home", operator_root=tmp_path)


def test_ordinary_registration_preserves_grounded_claim_and_artifacts(tmp_path: Path) -> None:
    workspace, ref, directory = _register(tmp_path)
    report = build_workspace_report(workspace, ref, counterfactual=False, run_id="grounded")
    assert (
        next(item for item in report.data["claims"] if item["reasons"] == ["exact_match"])[
            "verdict"
        ]
        == "grounded"
    )
    for child in directory.iterdir():
        assert child.stat().st_mode & 0o777 == 0o600
        assert child.stat().st_nlink == 1


def test_context_closes_if_final_freshness_check_fails(tmp_path: Path) -> None:
    workspace, ref, directory = _register(tmp_path)
    live = None
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        with workspace.open_snapshot(ref) as context:
            live = context.bundle
            (directory / "input.json").write_bytes(b"changed")
    assert live is not None
    with pytest.raises(sqlite3.ProgrammingError):
        live.connection.execute("SELECT 1")


@pytest.mark.parametrize(
    "artifact",
    [
        "case.db",
        "audit.jsonl",
        "claims.json",
        "manifest.json",
        "portable-manifest.json",
        "input.json",
    ],
)
def test_every_artifact_mutation_during_report_stops_and_closes(
    tmp_path: Path, artifact: str
) -> None:
    workspace, ref, directory = _register(tmp_path)
    live = None
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        with workspace.open_snapshot(ref) as context:
            live = context.bundle
            (directory / artifact).write_bytes((directory / artifact).read_bytes() + b"mutation")
            build_workspace_report(workspace, ref, counterfactual=False, run_id="tamper")
    assert live is not None
    with pytest.raises((sqlite3.ProgrammingError, VeridirError)):
        live.connection.execute("SELECT 1")


def test_context_closes_after_manifest_or_claim_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace, ref, _ = _register(tmp_path)
    import veridir.workspace

    monkeypatch.setattr(
        veridir.workspace,
        "bind_manifest",
        lambda *_args: (_ for _ in ()).throw(VeridirError("MANIFEST_SCHEMA_ERROR", "bad")),
    )
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        workspace.open_snapshot(ref).__enter__()


def test_second_registration_publication_failure_removes_new_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import veridir.workspace as workspace_module

    paths = build_tiny_case(tmp_path / "source")
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)

    def fail_insert(destination, source):
        raise sqlite3.OperationalError("injected")

    real_rename = workspace_module.os.rename

    def after_rename(source, destination):
        real_rename(source, destination)
        raise sqlite3.OperationalError("injected")

    monkeypatch.setattr(workspace_module.os, "rename", after_rename)
    with pytest.raises(sqlite3.OperationalError, match="injected"):
        workspace.register_case("new", paths["case"], paths["audit"])
    assert list((workspace.root / "snapshots").iterdir()) == []
    with workspace.store.connect() as connection:
        assert connection.execute("SELECT count(*) FROM snapshots").fetchone()[0] == 0


def test_rollback_refuses_to_delete_unrelated_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import veridir.workspace as module

    paths = build_tiny_case(tmp_path / "source")
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    real_rename = module.os.rename
    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    (unrelated / "keep").write_bytes(b"preserve")
    replacement_case = workspace.root / "snapshots" / "replacement-case"
    replacement_case.mkdir()

    def replace_then_fail(source, destination):
        real_rename(source, destination)
        real_rename(destination, workspace.root / "tmp" / "owned-backup")
        real_rename(unrelated, destination)
        real_rename(destination.parent, replacement_case)
        raise sqlite3.OperationalError("injected")

    monkeypatch.setattr(module.os, "rename", replace_then_fail)
    with pytest.raises((VeridirError, sqlite3.OperationalError)):
        workspace.register_case("new", paths["case"], paths["audit"])
    unrelated_root = workspace.root / "snapshots"
    replacements = [child for child in unrelated_root.iterdir()]
    assert len(replacements) == 1
    assert (next(replacements[0].iterdir()) / "keep").read_bytes() == b"preserve"
    assert replacement_case.exists()


def test_optional_size_limit_and_portable_manifest_fields(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    sqlite3.connect(paths["case"]).close()
    with paths["claims"].open("wb") as stream:
        stream.truncate(256 * 1024 * 1024 + 1)
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    with pytest.raises(VeridirError, match="SNAPSHOT_LIMIT_EXCEEDED"):
        workspace.register_case("large", paths["case"], paths["audit"], paths["claims"])


def test_portable_manifest_preserves_original_fields_and_snapshot_id(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    sqlite3.connect(paths["case"]).close()
    raw = json.loads(paths["manifest"].read_text())
    raw["collection_scope"]["preserved"] = "yes"
    raw["evidence_roots"] = ["/original/private"]
    raw["case_db_sha256"] = None
    raw["audit_sha256"] = None
    paths["manifest"].write_text(json.dumps(raw) + "\n")
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    result = workspace.register_case(
        "portable", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
    )
    directory = (
        workspace.root
        / "snapshots"
        / str(result.case_id)
        / result.snapshot_id.removeprefix("sha256:")
    )
    portable = json.loads((directory / "portable-manifest.json").read_text())
    assert portable["collection_scope"] == raw["collection_scope"]
    assert (
        portable["case_db_sha256"]
        == hashlib.sha256((directory / "case.db").read_bytes()).hexdigest()
    )
    assert (
        portable["audit_sha256"]
        == hashlib.sha256((directory / "audit.jsonl").read_bytes()).hexdigest()
    )
    assert portable["evidence_roots"] == []
    original_manifest_hash = hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest()
    from veridir.canonical import digest

    assert result.snapshot_id == "sha256:" + digest(
        {
            "schema": "veridir.snapshot/1",
            "database_sha256": portable["case_db_sha256"],
            "audit_sha256": portable["audit_sha256"],
            "claims_sha256": hashlib.sha256((directory / "claims.json").read_bytes()).hexdigest(),
            "manifest_sha256": original_manifest_hash,
        }
    )


def test_registration_rejects_special_file(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    special = tmp_path / "pipe"
    os.mkfifo(special)
    with pytest.raises(VeridirError, match="INPUT_UNSAFE"):
        workspace.register_case("pipe", special, paths["audit"])


@pytest.mark.parametrize("artifact", ["audit", "claims", "manifest"])
def test_auxiliary_final_recheck_rejects_swap_restore(
    tmp_path: Path, artifact: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = build_tiny_case(tmp_path / "source")
    _without_source_digests(paths["manifest"])
    alternate = build_tiny_case(tmp_path / "alternate")
    alternate["manifest"].write_text(alternate["manifest"].read_text() + "\n")
    backup = tmp_path / "original"
    backup.write_bytes(paths[artifact].read_bytes())
    replaced = False
    real_copy = Workspace._copy

    def swap(self, source, destination, limit, **kwargs):
        nonlocal replaced
        if source != paths[artifact] or artifact not in {"audit", "claims", "manifest"}:
            return real_copy(self, source, destination, limit, **kwargs)
        paths[artifact].write_bytes(alternate[artifact].read_bytes())
        try:
            return real_copy(self, source, destination, limit, **kwargs)
        finally:
            paths[artifact].write_bytes(backup.read_bytes())
            replaced = True

    monkeypatch.setattr(Workspace, "_copy", swap)
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    with pytest.raises(VeridirError, match="INPUT_(CHANGED|UNSAFE)") as failure:
        workspace.register_case(
            "race", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    assert replaced, failure.value.code


def test_final_source_hash_uses_held_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import veridir.workspace as module

    original = module._fingerprint_fd
    called = []

    def descriptor_hash(fd):
        called.append(fd)
        return original(fd)

    monkeypatch.setattr(module, "_fingerprint_fd", descriptor_hash)
    workspace, ref, directory = _register(tmp_path)
    assert len(called) >= 4
    assert (directory / "input.json").is_file()


def test_second_distinct_snapshot_reuses_owned_case_directory(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    _without_source_digests(paths["manifest"])
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    first = workspace.register_case(
        "case", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
    )
    paths["claims"].write_text(paths["claims"].read_text() + "\n")
    second = workspace.register_case(
        "case", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
    )
    assert second.case_id == first.case_id
    assert second.snapshot_id != first.snapshot_id
    parent = workspace.root / "snapshots" / str(first.case_id)
    assert parent.stat().st_mode & 0o777 == 0o700
    assert {child.name for child in parent.iterdir()} == {
        first.snapshot_id.removeprefix("sha256:"),
        second.snapshot_id.removeprefix("sha256:"),
    }
    workspace.open_snapshot(SnapshotRef(**first.model_dump())).__enter__().bundle.close()


def test_manifest_swap_restore_cannot_admit_mixed_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = build_tiny_case(tmp_path / "source")
    _without_source_digests(paths["manifest"])
    sqlite3.connect(paths["case"]).close()
    other = tmp_path / "other.json"
    other.write_bytes(paths["manifest"].read_bytes())
    build_tiny_case(tmp_path / "other")
    second_manifest = tmp_path / "other" / "tiny.manifest.json"
    _without_source_digests(second_manifest)
    second_manifest.write_text(
        second_manifest.read_text().replace("Frozen synthetic case", "Different case")
    )
    original_copy = Workspace._copy

    def swap(self, source, destination, limit, **kwargs):
        if source == paths["manifest"]:
            other.unlink()
            os.link(paths["manifest"], other)
            paths["manifest"].unlink()
            os.link(second_manifest, paths["manifest"])
            paths["manifest"].unlink()
            try:
                return original_copy(self, source, destination, limit, **kwargs)
            finally:
                os.link(other, paths["manifest"])
        return original_copy(self, source, destination, limit, **kwargs)

    monkeypatch.setattr(Workspace, "_copy", swap)
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    with pytest.raises(VeridirError, match="INPUT_(CHANGED|UNSAFE)"):
        workspace.register_case(
            "race", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    assert list((workspace.root / "tmp").iterdir()) == []


def test_empty_wal_with_shm_refuses_before_any_mutation(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "source")
    _without_source_digests(paths["manifest"])
    writer = sqlite3.connect(paths["case"])
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("PRAGMA wal_autocheckpoint=0")
    writer.execute("UPDATE sources SET windows_hash=windows_hash WHERE source_id=1")
    writer.commit()
    Path(str(paths["case"]) + "-wal").write_bytes(b"")
    original = {path: path.read_bytes() for path in paths.values()}
    sidecars = {
        suffix: Path(str(paths["case"]) + suffix).read_bytes() for suffix in ("-wal", "-shm")
    }
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    with pytest.raises(VeridirError, match="SNAPSHOT_CAPTURE_UNAVAILABLE"):
        workspace.register_case(
            "wal", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    assert {path: path.read_bytes() for path in paths.values()} == original
    assert {
        suffix: Path(str(paths["case"]) + suffix).read_bytes() for suffix in sidecars
    } == sidecars
    writer.close()


def test_config_hardlink_and_metadata_symlink_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.write_bytes(b"preserve")
    root = tmp_path / "home"
    root.mkdir(mode=0o700)
    os.link(outside, root / "config.json")
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(root, operator_root=tmp_path)
    assert outside.read_bytes() == b"preserve"
    assert not (root / "metadata.sqlite3").exists()
    (root / "config.json").unlink()
    (root / "metadata.sqlite3").symlink_to(outside)
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(root, operator_root=tmp_path)


def test_archive_fstat_opens_once_and_directory_stays_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace, ref, directory = _register(tmp_path)
    calls = 0
    real_open = os.open

    def fstat_failure(path, flags, **kwargs):
        nonlocal calls
        if path == directory.name and flags & os.O_DIRECTORY:
            calls += 1
            if calls == 1:
                fd = real_open(path, flags, **kwargs)
                try:
                    raise OSError("injected fstat")
                finally:
                    os.close(fd)
        return real_open(path, flags, **kwargs)

    monkeypatch.setattr("veridir.workspace.os.open", fstat_failure)
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        workspace.assert_snapshot_current(ref)
    directory.chmod(0o755)
    with pytest.raises(VeridirError, match="INPUT_CHANGED"):
        workspace.assert_snapshot_current(ref)


def test_proc_root_rejected_and_fuse_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(Path("/proc/self/fd/test-veridir"))
    import veridir.workspace as module

    monkeypatch.setattr(module, "_filesystem_is_network", lambda _path: True)
    with pytest.raises(VeridirError, match="WORKSPACE_UNSAFE"):
        Workspace(tmp_path / "home", operator_root=tmp_path)
