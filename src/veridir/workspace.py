from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from pydantic import Field, ValidationError

from veridir import __version__
from veridir.canonical import canonical_bytes, digest
from veridir.clock import format_timestamp
from veridir.errors import VeridirError
from veridir.manifest import CaseManifest, bind_manifest
from veridir.models import CaseBundle, StrictModel, validate_window_record
from veridir.mulder import iter_windows, load_case
from veridir.output import _open_chain
from veridir.providers.manual import ManualProvider
from veridir.report import SubmittedReport
from veridir.store import Store
from veridir.strict_json import loads_value

if TYPE_CHECKING:
    from veridir.jobs import Job

_PUBLICATION_LOCK = threading.Lock()
_MIB = 1024 * 1024
_LIMITS = {"case.db": 1024 * _MIB, "audit.jsonl": 256 * _MIB}
_OPTIONAL_LIMIT = 256 * _MIB
_NETWORK_FS = {
    0x00006969,  # NFS
    0x0000FF19,  # SMB2
    0xFF534D42,  # CIFS
    0x01161970,  # GFS
    0x013111A8,  # GPFS
    0x73757245,  # Ceph
    0x00C36400,  # Ceph older value
    0x064977A0,  # OCFS2
    0x24051905,  # 9P
    0x65735546,  # FUSE locality is not guaranteed; rejected conservatively.
}


class SnapshotRef(StrictModel):
    case_id: UUID
    snapshot_id: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class CaseRegistration(StrictModel):
    case_id: UUID
    snapshot_id: str


@dataclass(frozen=True)
class SnapshotContext:
    ref: SnapshotRef
    bundle: CaseBundle
    manifest: CaseManifest | None
    manifest_hash: str | None
    claims_bytes: bytes | None

    @property
    def snapshot_id(self) -> str:
        return self.ref.snapshot_id


@dataclass(frozen=True)
class _StoredSnapshot:
    path: Path
    database_sha256: str
    audit_sha256: str
    claims_sha256: str | None
    manifest_sha256: str | None
    artifacts: dict[str, str]


def _timestamp() -> str:
    return format_timestamp(datetime.now(UTC))


def _filesystem_is_network(path: Path) -> bool:
    if not hasattr(os, "statvfs"):
        raise VeridirError("WORKSPACE_UNSAFE", "Filesystem locality cannot be verified")
    os.statvfs(path)
    # Linux statvfs does not expose f_type; probe it without changing the filesystem.
    try:
        import ctypes

        buffer = ctypes.create_string_buffer(4096)
        libc = ctypes.CDLL(None, use_errno=True)
        result = libc.statfs(os.fsencode(path), buffer)
        if result != 0:
            raise OSError(ctypes.get_errno(), "statfs failed")
        magic = int.from_bytes(buffer.raw[:8], byteorder=sys.byteorder, signed=True)
        return magic in _NETWORK_FS
    except (OSError, AttributeError) as exc:
        raise VeridirError("WORKSPACE_UNSAFE", "Filesystem locality cannot be verified") from exc


def _identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _fingerprint_fd(fd: int) -> tuple[str, tuple[int, int, int, int, int]]:
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1:
        raise VeridirError("INPUT_UNSAFE", "Source is not a private regular file")
    os.lseek(fd, 0, os.SEEK_SET)
    hasher = hashlib.sha256()
    while block := os.read(fd, _MIB):
        hasher.update(block)
    after = os.fstat(fd)
    if before.st_dev != after.st_dev or before.st_ino != after.st_ino:
        raise VeridirError("INPUT_CHANGED", "Source identity changed during hashing")
    if _identity(before) != _identity(after):
        raise VeridirError("INPUT_CHANGED", "Source changed during hashing")
    return hasher.hexdigest(), _identity(before)


class Workspace:
    def __init__(self, root: Path, *, operator_root: Path | None = None) -> None:
        if sqlite3.sqlite_version_info < (3, 51, 3):
            raise VeridirError("WORKSPACE_UNSAFE", "SQLite 3.51.3 or newer is required")
        if not root.is_absolute():
            raise VeridirError("WORKSPACE_UNSAFE", "Workspace root must be absolute")
        self.root = Path(os.path.abspath(root))
        if not self.root.is_absolute() or any(
            part in self.root.parts[1:3] for part in ("proc", "sys", "dev")
        ):
            raise VeridirError("WORKSPACE_UNSAFE", "Workspace location is not supported")
        if not hasattr(os, "O_NOFOLLOW"):
            raise VeridirError("WORKSPACE_UNSAFE", "Descriptor-safe storage is unavailable")
        if operator_root is not None and not operator_root.is_absolute():
            raise VeridirError("WORKSPACE_UNSAFE", "Operator root must be absolute")
        authorized = Path(
            os.path.abspath(operator_root if operator_root is not None else Path.home())
        )
        if not authorized.is_absolute():
            raise VeridirError("WORKSPACE_UNSAFE", "Operator root must be absolute")
        try:
            if not self.root.is_relative_to(authorized):
                raise VeridirError("WORKSPACE_UNSAFE", "Workspace is outside its operator root")
            authorization_fd, _ = _open_chain(authorized)
            try:
                if os.fstat(authorization_fd).st_uid != os.getuid():
                    raise VeridirError("WORKSPACE_UNSAFE", "Operator root is not owner-controlled")
            finally:
                os.close(authorization_fd)
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            ancestor = self.root
            while True:
                ancestor_fd, _ = _open_chain(ancestor)
                try:
                    if os.fstat(ancestor_fd).st_uid != os.getuid():
                        raise VeridirError(
                            "WORKSPACE_UNSAFE", "Control path is not owner-controlled"
                        )
                finally:
                    os.close(ancestor_fd)
                if ancestor == authorized:
                    break
                ancestor = ancestor.parent
            fd, _ = _open_chain(self.root)
        except VeridirError as exc:
            raise VeridirError("WORKSPACE_UNSAFE", "Workspace path is unsafe") from exc
        except OSError as exc:
            raise VeridirError("WORKSPACE_UNSAFE", "Workspace cannot be created") from exc
        os.close(fd)
        info = self.root.stat(follow_symlinks=False)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o777 != 0o700
        ):
            raise VeridirError("WORKSPACE_UNSAFE", "Workspace must be private and local")
        try:
            network = _filesystem_is_network(self.root)
        except (OSError, VeridirError) as exc:
            raise VeridirError(
                "WORKSPACE_UNSAFE", "Filesystem locality cannot be verified"
            ) from exc
        if network:
            raise VeridirError("WORKSPACE_UNSAFE", "Workspace must be on a local filesystem")
        for name in (
            "snapshots",
            "runs",
            "previews",
            "comparisons",
            "benchmarks",
            "jobs",
            "tmp",
        ):
            path = self.root / name
            try:
                path.mkdir(mode=0o700, exist_ok=True)
                path_fd, _ = _open_chain(path)
                info = os.fstat(path_fd)
            except (OSError, VeridirError) as exc:
                raise VeridirError("WORKSPACE_UNSAFE", "Workspace resource path is unsafe") from exc
            finally:
                if "path_fd" in locals():
                    os.close(path_fd)
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o777 != 0o700
            ):
                raise VeridirError(
                    "WORKSPACE_UNSAFE", "Workspace resource directory is not private"
                )
        config_path = self.root / "config.json"
        if config_path.exists() or config_path.is_symlink():
            info = config_path.stat(follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise VeridirError("WORKSPACE_UNSAFE", "Workspace configuration is unsafe")
        else:
            self._write_json(config_path, {"schema": "veridir.workspace/1"})
        self.store = Store(self.root)
        lock_fd = os.open(
            self.root / "control.lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
        )
        try:
            info = os.fstat(lock_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise VeridirError("WORKSPACE_UNSAFE", "Control lock is not a normal file")
            os.fchmod(lock_fd, 0o600)
            import fcntl

            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, VeridirError) as exc:
            os.close(lock_fd)
            if isinstance(exc, VeridirError):
                raise
            raise VeridirError("WORKSPACE_LOCKED", "Workspace is already in use") from exc
        self.control_lock = lock_fd
        self._registration_lock = threading.Lock()

    def close(self) -> None:
        if hasattr(self, "control_lock"):
            os.close(self.control_lock)
            del self.control_lock

    def __enter__(self) -> Workspace:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _source(self, path: Path | None, *, required: bool) -> Path | None:
        if path is None:
            if required:
                raise VeridirError("INPUT_NOT_FOUND", "Required source input is absent")
            return None
        candidate = Path(os.path.abspath(path))
        if (
            not Path(path).is_absolute()
            or candidate.is_relative_to(self.root)
            or any(candidate.is_relative_to(Path(item)) for item in ("/proc", "/sys", "/dev"))
        ):
            raise VeridirError("INPUT_UNSAFE", "Source input location is not allowed")
        try:
            parent, _ = _open_chain(candidate.parent)
            parent_info = os.fstat(parent)
            os.close(parent)
            info = candidate.stat(follow_symlinks=False)
        except FileNotFoundError as exc:
            raise VeridirError("INPUT_NOT_FOUND", "Source input not found") from exc
        except (OSError, VeridirError) as exc:
            raise VeridirError("INPUT_UNSAFE", "Source input path is unsafe") from exc
        if (
            not stat.S_ISREG(info.st_mode)
            or not stat.S_ISDIR(parent_info.st_mode)
            or parent_info.st_uid != os.getuid()
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or _filesystem_is_network(candidate.parent)
        ):
            raise VeridirError("INPUT_UNSAFE", "Source must be a normal local file")
        return candidate

    def _read(self, path: Path, *, limit: int, descriptor: int | None = None) -> bytes:
        flags = os.O_RDONLY | os.O_NOFOLLOW
        try:
            fd = os.open(path, flags) if descriptor is None else descriptor
        except FileNotFoundError as exc:
            raise VeridirError("REPORT_NOT_FOUND", "Archived artifact is missing") from exc
        except OSError as exc:
            raise VeridirError("INPUT_CHANGED", "Archived artifact cannot be opened") from exc
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != os.getuid()
                or before.st_nlink != 1
                or before.st_size > limit
            ):
                raise VeridirError("INPUT_CHANGED", "Archived artifact is unsafe")
            chunks: list[bytes] = []
            while block := os.read(fd, _MIB):
                chunks.append(block)
            after = os.fstat(fd)
            if _identity(before) != _identity(after):
                raise VeridirError("INPUT_CHANGED", "Archived artifact changed while reading")
            return b"".join(chunks)
        finally:
            if descriptor is None:
                os.close(fd)

    def _write_json(self, path: Path, value: Any, *, overwrite: bool = False) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | (0 if overwrite else os.O_EXCL)
        try:
            fd = os.open(path, flags, 0o600)
        except OSError as exc:
            raise VeridirError("WORKSPACE_UNSAFE", "Workspace file is unsafe") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise VeridirError(
                    "WORKSPACE_UNSAFE", "Workspace file is not a private regular file"
                )
            os.ftruncate(fd, 0)
            os.fchmod(fd, 0o600)
            os.write(fd, canonical_bytes(value) + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)

    def _copy(
        self, source: Path, destination: Path, limit: int, *, descriptor: int | None = None
    ) -> dict[str, Any]:
        try:
            source_fd = (
                os.open(source, os.O_RDONLY | os.O_NOFOLLOW) if descriptor is None else descriptor
            )
        except OSError as exc:
            raise VeridirError("INPUT_UNREADABLE", "Source input cannot be opened") from exc
        try:
            os.lseek(source_fd, 0, os.SEEK_SET)
            before = os.fstat(source_fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise VeridirError("INPUT_UNSAFE", "Source is not a normal file")
            if before.st_size > limit:
                raise VeridirError("SNAPSHOT_LIMIT_EXCEEDED", "Snapshot input exceeds size bound")
            output = os.open(
                destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
            hasher = hashlib.sha256()
            try:
                while block := os.read(source_fd, _MIB):
                    hasher.update(block)
                    view = memoryview(block)
                    while view:
                        view = view[os.write(output, view) :]
                os.fsync(output)
                info = os.fstat(output)
                if info.st_nlink != 1 or info.st_size != before.st_size:
                    raise VeridirError("INPUT_UNSAFE", "Snapshot copy is not a normal file")
            finally:
                os.close(output)
            after = os.fstat(source_fd)
            if _identity(before) != _identity(after):
                raise VeridirError("INPUT_CHANGED", "Source changed while being copied")
            return {
                "sha256": hasher.hexdigest(),
                "size": before.st_size,
                "identity": list(_identity(before)),
            }
        finally:
            if descriptor is None:
                os.close(source_fd)

    def _row(self, ref: SnapshotRef) -> _StoredSnapshot:
        connection = self.store.connect()
        try:
            row = connection.execute(
                "SELECT * FROM snapshots WHERE case_id=? AND id=?",
                (str(ref.case_id), ref.snapshot_id),
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            raise VeridirError("SNAPSHOT_NOT_FOUND", "Snapshot does not belong to this case")
        path = self.root / "snapshots" / str(ref.case_id) / ref.snapshot_id.removeprefix("sha256:")
        artifacts = loads_value(row["artifacts_sha256_json"])
        if not isinstance(artifacts, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in artifacts.items()
        ):
            raise VeridirError("INPUT_CHANGED", "Snapshot artifact metadata is invalid")
        return _StoredSnapshot(
            path=path,
            database_sha256=row["database_sha256"],
            audit_sha256=row["audit_sha256"],
            claims_sha256=row["claims_sha256"],
            manifest_sha256=row["manifest_sha256"],
            artifacts=artifacts,
        )

    def _file_digest(self, directory: int, name: str) -> str:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        except OSError as exc:
            raise VeridirError("INPUT_CHANGED", "Snapshot artifact is missing") from exc
        try:
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != os.getuid()
                or before.st_nlink != 1
                or before.st_mode & 0o777 != 0o600
            ):
                raise VeridirError("INPUT_CHANGED", "Snapshot artifact permissions changed")
            hasher = hashlib.sha256()
            while block := os.read(fd, _MIB):
                hasher.update(block)
            if _identity(before) != _identity(os.fstat(fd)):
                raise VeridirError("INPUT_CHANGED", "Snapshot artifact changed during hashing")
            return hasher.hexdigest()
        finally:
            os.close(fd)

    def _digest_directory(self, directory: int, name: str) -> bytes:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        except OSError as exc:
            raise VeridirError("INPUT_CHANGED", "Snapshot artifact cannot be opened") from exc
        try:
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != os.getuid()
                or before.st_nlink != 1
                or before.st_mode & 0o777 != 0o600
            ):
                raise VeridirError("INPUT_CHANGED", "Snapshot artifact is unsafe")
            chunks: list[bytes] = []
            while block := os.read(fd, _MIB):
                chunks.append(block)
            if _identity(before) != _identity(os.fstat(fd)):
                raise VeridirError("INPUT_CHANGED", "Snapshot artifact changed while reading")
            return b"".join(chunks)
        finally:
            os.close(fd)

    def assert_snapshot_current(self, ref: SnapshotRef) -> None:
        stored = self._row(ref)
        try:
            case_fd, _ = _open_chain(stored.path.parent)
            try:
                directory = None
                try:
                    directory = os.open(
                        stored.path.name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=case_fd,
                    )
                    info = os.fstat(directory)
                except BaseException:
                    if directory is not None:
                        os.close(directory)
                    raise
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_mode & 0o777 != 0o700
                ):
                    raise VeridirError("INPUT_CHANGED", "Snapshot directory is unsafe")
                visible = os.stat(stored.path.name, dir_fd=case_fd, follow_symlinks=False)
                if not stat.S_ISDIR(visible.st_mode) or (visible.st_dev, visible.st_ino) != (
                    info.st_dev,
                    info.st_ino,
                ):
                    raise VeridirError(
                        "INPUT_CHANGED", "Snapshot directory changed during validation"
                    )
            finally:
                os.close(case_fd)
        except VeridirError as exc:
            if exc.code == "INPUT_CHANGED":
                raise
            raise VeridirError("INPUT_CHANGED", "Snapshot directory changed") from exc
        except OSError as exc:
            raise VeridirError("INPUT_CHANGED", "Snapshot directory cannot be opened") from exc
        try:
            names = os.listdir(directory)
            expected = set(stored.artifacts)
            actual = {name for name in names if name not in {"case.db-wal", "case.db-shm"}}
            if actual != expected or any(name in names for name in ("case.db-wal", "case.db-shm")):
                raise VeridirError("INPUT_CHANGED", "Snapshot contents differ from registration")
            for name, expected_hash in stored.artifacts.items():
                if self._file_digest(directory, name) != expected_hash:
                    raise VeridirError("INPUT_CHANGED", "Snapshot artifact digest differs")
            input_data = self._digest_directory(directory, "input.json")
            if hashlib.sha256(input_data).hexdigest() != stored.artifacts["input.json"]:
                raise VeridirError("INPUT_CHANGED", "Snapshot input descriptor differs")
            descriptor = loads_value(input_data.decode())
            if descriptor.get("schema") != "veridir.snapshot-input/1":
                raise VeridirError("INPUT_CHANGED", "Snapshot descriptor is invalid")
            for name in ("claims.json", "manifest.json", "portable-manifest.json"):
                present = name in stored.artifacts
                if descriptor["artifacts"][name]["present"] is not present:
                    raise VeridirError("INPUT_CHANGED", "Snapshot optional artifact changed")
        except (KeyError, TypeError, UnicodeError, VeridirError) as exc:
            if isinstance(exc, VeridirError) and exc.code == "INPUT_CHANGED":
                raise
            raise VeridirError("INPUT_CHANGED", "Snapshot descriptor is invalid") from exc
        finally:
            os.close(directory)

    def _cleanup_owned_directory(self, path: Path, expected: os.stat_result) -> None:
        """Remove only known generated files from the exact directory created here."""
        try:
            parent, _ = _open_chain(path.parent)
            try:
                fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            except FileNotFoundError:
                return
            try:
                info = os.fstat(fd)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.getuid()
                    or (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino)
                ):
                    return
                known = {
                    "case.db",
                    "case.db-wal",
                    "case.db-shm",
                    "case.db-journal",
                    "audit.jsonl",
                    "claims.json",
                    "manifest.json",
                    "portable-manifest.json",
                    "input.json",
                }
                if set(os.listdir(fd)) - known:
                    return
                for name in known:
                    try:
                        entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if (
                        stat.S_ISREG(entry.st_mode)
                        and entry.st_uid == os.getuid()
                        and entry.st_nlink == 1
                    ):
                        os.unlink(name, dir_fd=fd)
            finally:
                os.close(fd)
            visible = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if (visible.st_dev, visible.st_ino) == (info.st_dev, info.st_ino):
                os.rmdir(path.name, dir_fd=parent)
        except (OSError, VeridirError):
            # Never delete a replacement or an unrecognized file during rollback.
            return
        finally:
            if "parent" in locals():
                os.close(parent)

    def _remove_owned_empty_directory(self, path: Path, expected: os.stat_result) -> None:
        try:
            parent, _ = _open_chain(path.parent)
            try:
                fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    info = os.fstat(fd)
                    if (
                        not stat.S_ISDIR(info.st_mode)
                        or info.st_uid != os.getuid()
                        or info.st_mode & 0o777 != 0o700
                        or (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino)
                        or os.listdir(fd)
                    ):
                        return
                finally:
                    os.close(fd)
                visible = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                if stat.S_ISDIR(visible.st_mode) and (visible.st_dev, visible.st_ino) == (
                    expected.st_dev,
                    expected.st_ino,
                ):
                    os.rmdir(path.name, dir_fd=parent)
            finally:
                os.close(parent)
        except (OSError, VeridirError):
            return

    def _capture_database(
        self,
        source: Path,
        destination: Path,
        pinned: int,
        expected: tuple[str, tuple[int, int, int, int, int]],
    ) -> None:
        before_hash, before_identity = expected
        wal = Path(str(source) + "-wal")
        if wal.is_file() and wal.stat(follow_symlinks=False).st_size == 0:
            raise VeridirError("SNAPSHOT_CAPTURE_UNAVAILABLE", "SQLite WAL is empty")
        original_wal = wal.read_bytes() if wal.is_file() else None
        if original_wal is not None and (
            len(original_wal) < 32
            or original_wal[:4] not in {b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"}
        ):
            raise VeridirError("SNAPSHOT_CAPTURE_UNAVAILABLE", "SQLite WAL is invalid")
        try:
            if os.pread(pinned, 16, 0) != b"SQLite format 3\x00":
                raise VeridirError(
                    "INPUT_KIND_UNSUPPORTED",
                    "Capture volatile evidence into a Mulder database before registration",
                )
            # mode=ro preserves source; direct path lets SQLite resolve its WAL.
            # The pinned identity and original bytes are checked below, never immutable=1.
            original = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=5)
            original.execute("PRAGMA query_only=ON")
            try:
                backup = sqlite3.connect(destination)
                try:
                    original.backup(backup)
                finally:
                    backup.close()
            finally:
                original.close()
            os.chmod(destination, 0o600)
            normalized = sqlite3.connect(destination)
            try:
                normalized.execute("PRAGMA journal_mode=DELETE").fetchone()
                normalized.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                normalized.close()
            except BaseException:
                normalized.close()
                raise
            for suffix in ("-wal", "-shm"):
                sidecar = Path(str(destination) + suffix)
                if sidecar.exists():
                    sidecar.unlink()
        except sqlite3.Error as exc:
            raise VeridirError("SNAPSHOT_CAPTURE_UNAVAILABLE", "Database capture failed") from exc
        after_hash, after_identity = _fingerprint_fd(pinned)
        if before_hash != after_hash or before_identity != after_identity:
            raise VeridirError("INPUT_CHANGED", "Database capture changed its source")
        if original_wal is not None and (not wal.is_file() or wal.read_bytes() != original_wal):
            raise VeridirError("INPUT_CHANGED", "Database WAL changed during capture")
        info = destination.stat(follow_symlinks=False)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > _LIMITS["case.db"]
        ):
            raise VeridirError("SNAPSHOT_LIMIT_EXCEEDED", "Captured database exceeds size bound")

    def register_case(
        self,
        label: str,
        case_db: Path,
        audit_jsonl: Path,
        claims: Path | None = None,
        manifest: Path | None = None,
        before_commit: Callable[[sqlite3.Connection, CaseRegistration], None] | None = None,
    ) -> CaseRegistration:
        if not isinstance(label, str) or not label or len(label) > 200:
            raise VeridirError("INPUT_SCHEMA_ERROR", "Case label must be 1-200 characters")
        sources = {
            "case.db": self._source(case_db, required=True),
            "audit.jsonl": self._source(audit_jsonl, required=True),
            "claims.json": self._source(claims, required=False),
            "manifest.json": self._source(manifest, required=False),
        }
        fingerprints: dict[str, Any] = {}
        source_descriptors: dict[str, int] = {}
        try:
            for name, path in sources.items():
                if path is None:
                    continue
                limit = _LIMITS.get(name, _OPTIONAL_LIMIT)
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                source_descriptors[name] = fd
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_nlink != 1
                ):
                    raise VeridirError("INPUT_UNSAFE", "Source is not a private regular file")
                source_hash, stamp = _fingerprint_fd(fd)
                if info.st_size > limit:
                    raise VeridirError(
                        "SNAPSHOT_LIMIT_EXCEEDED", "Snapshot input exceeds size bound"
                    )
                if (info.st_dev, info.st_ino) != stamp[:2]:
                    raise VeridirError(
                        "INPUT_CHANGED", "Source identity changed before registration"
                    )
                fingerprints[name] = {"sha256": source_hash, "identity": list(stamp)}
        except BaseException:
            for fd in source_descriptors.values():
                os.close(fd)
            raise
        staging = Path(tempfile.mkdtemp(prefix=".register-", dir=self.root / "tmp"))
        staging_identity = staging.stat(follow_symlinks=False)
        final: Path | None = None
        published = False
        committed = False
        try:
            original_manifest: CaseManifest | None = None
            if sources["manifest.json"] is not None:
                original_manifest_bytes = self._read(
                    sources["manifest.json"],
                    limit=_OPTIONAL_LIMIT,
                    descriptor=source_descriptors["manifest.json"],
                )
                try:
                    loads_value(original_manifest_bytes.decode())
                    original_manifest = CaseManifest.model_validate_json(
                        original_manifest_bytes.decode(), by_alias=True
                    )
                except (UnicodeError, ValidationError, VeridirError) as exc:
                    raise VeridirError(
                        "MANIFEST_SCHEMA_ERROR", "Invalid case coverage manifest"
                    ) from exc
            database_source = sources["case.db"]
            assert database_source is not None
            self._capture_database(
                database_source,
                staging / "case.db",
                source_descriptors["case.db"],
                (
                    fingerprints["case.db"]["sha256"],
                    tuple(fingerprints["case.db"]["identity"]),
                ),
            )
            for name in ("audit.jsonl", "claims.json", "manifest.json"):
                source = sources[name]
                if source is not None:
                    self._copy(
                        source,
                        staging / name,
                        _LIMITS.get(name, _OPTIONAL_LIMIT),
                        descriptor=source_descriptors[name],
                    )
            db_hash = self._file_digest_checked(staging / "case.db")
            audit_hash = self._file_digest_checked(staging / "audit.jsonl")
            if original_manifest is not None:
                if original_manifest.case_db_sha256 not in {
                    None,
                    db_hash,
                } or original_manifest.audit_sha256 not in {None, audit_hash}:
                    raise VeridirError(
                        "SNAPSHOT_MANIFEST_STALE", "Manifest does not match source inputs"
                    )
            bundle = load_case(staging / "case.db", staging / "audit.jsonl")
            try:
                portable_manifest = (
                    original_manifest.model_copy(
                        update={
                            "case_db_sha256": db_hash,
                            "audit_sha256": audit_hash,
                            "evidence_roots": [],
                        }
                    )
                    if original_manifest is not None
                    else None
                )
                bound = bind_manifest(portable_manifest, bundle)
                for window in iter_windows(bundle, list(bundle.sources)):
                    _validate_snapshot_windows(window, bundle.sources[window.source_id])
                from veridir.mulder import assert_input_unchanged

                assert_input_unchanged(bundle, verify_bytes=True)
                ManualProvider.from_path(sources["claims.json"] and staging / "claims.json", bundle)
                if bundle.case_db_sha256 != db_hash or bundle.audit_sha256 != audit_hash:
                    raise VeridirError("INPUT_CHANGED", "Captured input hashes changed")
            finally:
                bundle.close()
            claims_hash = (
                self._file_digest_checked(staging / "claims.json")
                if sources["claims.json"] is not None
                else None
            )
            manifest_hash = (
                self._file_digest_checked(staging / "manifest.json")
                if sources["manifest.json"] is not None
                else None
            )
            if bound is not None:
                self._write_json(
                    staging / "portable-manifest.json",
                    bound.model_dump(by_alias=True, mode="json"),
                )
            snapshot_id = "sha256:" + digest(
                {
                    "schema": "veridir.snapshot/1",
                    "database_sha256": db_hash,
                    "audit_sha256": audit_hash,
                    "claims_sha256": claims_hash,
                    "manifest_sha256": manifest_hash,
                }
            )
            created_at = _timestamp()
            descriptor: dict[str, Any] = {
                "schema": "veridir.snapshot-input/1",
                "mulder_case_id": bundle.case_id,
                "label": label,
                "registered_at": created_at,
                "tool_version": __version__,
                "sources": {
                    name: {
                        "source": fingerprints[name],
                        "stored_sha256": self._file_digest_checked(staging / name),
                    }
                    if name in fingerprints
                    else None
                    for name in sources
                },
                "artifacts": {
                    name: {"present": (staging / name).exists()}
                    for name in (
                        "case.db",
                        "audit.jsonl",
                        "claims.json",
                        "manifest.json",
                        "portable-manifest.json",
                    )
                },
            }
            self._write_json(staging / "input.json", descriptor)
            readback = loads_value((staging / "input.json").read_text())
            if readback != descriptor:
                raise VeridirError("INPUT_CHANGED", "Snapshot descriptor readback failed")
            for name, path in sources.items():
                if path is None:
                    continue
                current_hash, current_identity = _fingerprint_fd(source_descriptors[name])
                source = descriptor["sources"][name]["source"]
                if source["sha256"] != current_hash or source["identity"] != list(current_identity):
                    raise VeridirError("INPUT_CHANGED", "Source changed during registration")
            portable_hash = (
                self._file_digest_checked(staging / "portable-manifest.json")
                if bound is not None
                else None
            )
            artifacts = {
                name: self._file_digest_checked(staging / name)
                for name in (
                    "case.db",
                    "audit.jsonl",
                    "claims.json",
                    "manifest.json",
                    "portable-manifest.json",
                    "input.json",
                )
                if (staging / name).exists()
            }
            case_id: UUID | None = None
            case_directory_created = False
            case_directory_info: os.stat_result | None = None
            with self.store.transaction() as connection:
                row = connection.execute(
                    "SELECT id FROM cases WHERE mulder_case_id=? AND label=?",
                    (bundle.case_id, label),
                ).fetchone()
                case_id = UUID(row["id"]) if row else uuid4()
                if row is None:
                    connection.execute(
                        "INSERT INTO cases(id,mulder_case_id,label,created_at) VALUES (?,?,?,?)",
                        (str(case_id), bundle.case_id, label, created_at),
                    )
                existing = connection.execute(
                    "SELECT id FROM snapshots WHERE case_id=? AND id=?",
                    (str(case_id), snapshot_id),
                ).fetchone()
                final = self.root / "snapshots" / str(case_id) / snapshot_id.removeprefix("sha256:")
                if existing is not None:
                    self.assert_snapshot_current(
                        SnapshotRef(case_id=case_id, snapshot_id=snapshot_id)
                    )
                else:
                    try:
                        final.parent.mkdir(mode=0o700, exist_ok=False)
                        case_directory_created = True
                    except FileExistsError:
                        pass
                    case_fd, _ = _open_chain(final.parent)
                    try:
                        info = os.fstat(case_fd)
                        if (
                            not stat.S_ISDIR(info.st_mode)
                            or info.st_uid != os.getuid()
                            or info.st_mode & 0o777 != 0o700
                        ):
                            raise VeridirError("INPUT_UNSAFE", "Case archive directory is unsafe")
                    finally:
                        os.close(case_fd)
                    case_directory_info = info
                    published = True
                    os.rename(staging, final)
                    connection.execute(
                        "INSERT INTO snapshots(case_id,id,database_sha256,audit_sha256,"
                        "claims_sha256,manifest_sha256,artifacts_sha256_json,created_at) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        (
                            str(case_id),
                            snapshot_id,
                            db_hash,
                            audit_hash,
                            claims_hash,
                            portable_hash,
                            canonical_bytes(artifacts).decode(),
                            created_at,
                        ),
                    )
                committed_registration = CaseRegistration(case_id=case_id, snapshot_id=snapshot_id)
                if before_commit is not None:
                    before_commit(connection, committed_registration)
            committed = True
            return committed_registration
        finally:
            for fd in source_descriptors.values():
                os.close(fd)
            if staging.exists():
                self._cleanup_owned_directory(staging, staging_identity)
            if published and not committed and final is not None:
                if final.exists():
                    self._cleanup_owned_directory(final, staging_identity)
                if case_directory_created and case_directory_info is not None:
                    self._remove_owned_empty_directory(final.parent, case_directory_info)

    _PUBLICATION_LOCK = threading.Lock()

    @staticmethod
    def semantic_digest(data: dict[str, Any]) -> str:
        return digest({key: value for key, value in data.items() if key != "generated_at"})

    def _row_at(self: Workspace, connection: sqlite3.Connection, job_id: UUID) -> Job:
        from veridir.jobs import _row_job

        row = connection.execute("SELECT * FROM jobs WHERE id=?", (str(job_id),)).fetchone()
        assert row is not None
        return _row_job(row)

    def _interrupt_row(self: Workspace, connection: sqlite3.Connection, job: Job, code: str) -> Job:
        from veridir.jobs import _now

        changed = connection.execute(
            "UPDATE jobs SET state='interrupted',error_code=?,lease_until=NULL,version=version+1,"
            "updated_at=? WHERE id=? AND version=? "
            "AND state IN ('running','publishing','interrupted')",
            (code, _now(), str(job.id), job.version),
        )
        if changed.rowcount != 1:
            return self._row_at(connection, job.id)
        connection.execute(
            "UPDATE runs SET state='interrupted',updated_at=? WHERE id=? "
            "AND state IN ('running','publishing','interrupted')",
            (_now(), str(job.resource_id)),
        )
        return self._row_at(connection, job.id)

    def _queue_missing_manual_artifact(self, connection: sqlite3.Connection, job: Job) -> Job:
        from veridir.jobs import _now

        changed = connection.execute(
            "UPDATE jobs SET state='queued',worker_id=NULL,lease_until=NULL,"
            "error_code=NULL,version=version+1,updated_at=? WHERE id=? AND version=? "
            "AND state IN ('running','publishing','interrupted')",
            (_now(), str(job.id), job.version),
        )
        if changed.rowcount != 1:
            return self._row_at(connection, job.id)
        connection.execute(
            "UPDATE runs SET state='queued',updated_at=? WHERE id=? "
            "AND state IN ('running','publishing','interrupted')",
            (_now(), str(job.resource_id)),
        )
        return self._row_at(connection, job.id)

    def publish_new_artifact(
        self: Workspace,
        job_id: UUID,
        *,
        expected_job_version: int,
        expected_worker_id: str,
        expected_run_id: UUID,
        expected_request_id: str,
        report: SubmittedReport,
    ) -> Path:
        if (
            not isinstance(report, SubmittedReport)
            or report.data.get("run_id") != str(expected_run_id)
            or report.data.get("request_id") != expected_request_id
        ):
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Report identity does not match job")
        from veridir.workspace import SnapshotRef

        destination = self.root / "runs" / str(expected_run_id) / "report.json"
        with self._PUBLICATION_LOCK:
            # CAS state must be rechecked before every publication or identity test.
            with self.store.transaction() as connection:
                row = connection.execute("SELECT * FROM jobs WHERE id=?", (str(job_id),)).fetchone()
                if row is None:
                    raise VeridirError("JOB_NOT_FOUND", "Job does not exist")
                from veridir.jobs import _row_job

                job = _row_job(row)
                if (
                    job.state != "publishing"
                    or (job.version, job.worker_id, job.resource_id)
                    != (expected_job_version, expected_worker_id, expected_run_id)
                    or digest(job.input_json) != job.input_digest
                    or job.input_json.get("run_id") != str(expected_run_id)
                    or job.input_json.get("core_request_id") != expected_request_id
                ):
                    raise VeridirError("JOB_OWNERSHIP_LOST", "Job publication identity changed")
                ref = SnapshotRef(
                    case_id=UUID(job.input_json["ref"]["case_id"]),
                    snapshot_id=job.input_json["ref"]["snapshot_id"],
                )
                self._check_provenance(job.input_json, report.data)
                # Fresh publication, including existing-byte adoption, proves all inputs current.
                # Historical recovery uses a separate descriptor-only stale check.
                self.assert_snapshot_current(ref)

            parent, _ = _open_chain(destination.parent.parent)
            try:
                try:
                    os.mkdir(str(expected_run_id), mode=0o700, dir_fd=parent)
                except FileExistsError:
                    pass
                directory = os.open(
                    str(expected_run_id),
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=parent,
                )
            finally:
                os.close(parent)
            try:
                try:
                    fd = os.open(
                        "report.json",
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        0o600,
                        dir_fd=directory,
                    )
                except FileExistsError:
                    fd = None
                if fd is None:
                    data = self._digest_directory(directory, "report.json")
                    try:
                        existing = loads_value(data.decode())
                    except (ValueError, UnicodeError) as exc:
                        raise VeridirError(
                            "REPORT_IDENTITY_CONFLICT", "Existing report is unreadable"
                        ) from exc
                    if not isinstance(existing, dict) or self.semantic_digest(
                        existing
                    ) != self.semantic_digest(report.data):
                        raise VeridirError(
                            "REPORT_IDENTITY_CONFLICT", "Existing report provenance conflicts"
                        )
                    self._check_provenance(job.input_json, existing)
                else:
                    try:
                        data = canonical_bytes(report.data) + b"\n"
                        view = memoryview(data)
                        while view:
                            view = view[os.write(fd, view) :]
                        os.fsync(fd)
                        info = os.fstat(fd)
                        if (
                            not stat.S_ISREG(info.st_mode)
                            or info.st_uid != os.getuid()
                            or info.st_nlink != 1
                            or info.st_mode & 0o777 != 0o600
                        ):
                            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Report file is unsafe")
                    finally:
                        os.close(fd)
                    data = self._digest_directory(directory, "report.json")
                if loads_value(data.decode()) != report.data and fd is not None:
                    raise VeridirError("REPORT_IDENTITY_CONFLICT", "Report readback differs")
                os.fsync(directory)
            finally:
                os.close(directory)
            return destination

    def _check_provenance(self, input_data: dict[str, Any], report: dict[str, Any]) -> None:
        artifacts = input_data["artifact_digests"]
        expected = {
            "run_id": input_data["run_id"],
            "request_id": input_data["core_request_id"],
            "project_version": input_data["package_version"],
            "schema_version": input_data["schema_version"],
            "case_db": artifacts["case.db"],
            "audit": artifacts["audit.jsonl"],
            "portable": artifacts.get("portable-manifest.json"),
            "sqlite": input_data["sqlite_version"],
            "schema_digest": input_data["schema_digest"],
        }
        if (
            report.get("run_id") != expected["run_id"]
            or report.get("request_id") != expected["request_id"]
            or report.get("project_version") != expected["project_version"]
            or report.get("schema_version") != expected["schema_version"]
            or report.get("input", {}).get("case_db_sha256") != expected["case_db"]
            or report.get("input", {}).get("audit_sha256") != expected["audit"]
            or report.get("input", {}).get("manifest_sha256") != expected["portable"]
            or report.get("runtime", {}).get("sqlite") != expected["sqlite"]
            or report.get("runtime", {}).get("package_version") != expected["project_version"]
            or report.get("provider", {}).get("schema_digest") != expected["schema_digest"]
            or report.get("provider", {}).get("kind") != "manual"
            or report.get("provider", {}).get("origin") is not None
            or report.get("provider", {}).get("requested_model") is not None
            or report.get("counterfactual", {}).get("evaluated") is not input_data["counterfactual"]
            or (
                not input_data["counterfactual"]
                and report.get("counterfactual") != {"evaluated": False}
            )
            or (
                input_data["candidate_id"] is not None
                and (
                    len(report.get("claims", [])) != 1
                    or report["claims"][0].get("claim_id")
                    != input_data["candidate_claim"]["claim_id"]
                )
            )
        ):
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Report provenance tuple differs")

    def commit_job(
        self: Workspace,
        job_id: UUID,
        *,
        expected_job_version: int,
        expected_worker_id: str,
        expected_run_id: UUID,
        expected_request_id: str,
        report: SubmittedReport,
        path: Path,
    ) -> Job:
        from veridir.jobs import _now

        with self._PUBLICATION_LOCK:
            data = self._read(path, limit=256 * 1024 * 1024)
            try:
                actual = loads_value(data.decode())
            except (UnicodeError, ValueError) as exc:
                raise VeridirError(
                    "REPORT_IDENTITY_CONFLICT", "Report cannot be committed"
                ) from exc
            if not isinstance(actual, dict) or self.semantic_digest(actual) != self.semantic_digest(
                report.data
            ):
                raise VeridirError("REPORT_IDENTITY_CONFLICT", "Report semantic identity differs")
            state = "degraded" if report.status else "complete"
            result = {"run_id": str(expected_run_id), "state": state}
            with self.store.transaction() as connection:
                job = self._row_at(connection, job_id)
                assert_candidate_approval(connection, job.input_json)
                changed = connection.execute(
                    "UPDATE jobs SET state=?,result_json=?,error_code=NULL,"
                    "version=version+1,updated_at=? "
                    "WHERE id=? AND state='publishing' AND version=? "
                    "AND worker_id=? AND resource_id=?",
                    (
                        state,
                        canonical_bytes(result).decode(),
                        _now(),
                        str(job_id),
                        expected_job_version,
                        expected_worker_id,
                        str(expected_run_id),
                    ),
                )
                if changed.rowcount != 1:
                    raise VeridirError("JOB_OWNERSHIP_LOST", "Job commit identity changed")
                run_change = connection.execute(
                    "UPDATE runs SET state=?,request_id=?,result_id=?,report_sha256=?,"
                    "report_semantic_digest=?,status=?,snapshot_current=1,"
                    "stale_reason=NULL,updated_at=? "
                    "WHERE id=? AND state='publishing'",
                    (
                        state,
                        expected_request_id,
                        report.data.get("result_id"),
                        hashlib.sha256(data).hexdigest(),
                        self.semantic_digest(report.data),
                        report.status,
                        _now(),
                        str(expected_run_id),
                    ),
                )
                if run_change.rowcount != 1:
                    raise VeridirError("JOB_OWNERSHIP_LOST", "Run commit identity changed")
                candidate_id = job.input_json.get("candidate_id")
                if candidate_id is not None:
                    settle_candidate_report(
                        connection,
                        UUID(candidate_id),
                        expected_run_id,
                        actual["claims"][0],
                        candidate_digest=job.input_json["candidate_digest"],
                    )
                connection.execute(
                    "UPDATE idempotency SET response_json=? WHERE resource_id=?",
                    (canonical_bytes(result).decode(), str(job_id)),
                )
                return self._row_at(connection, job_id)

    def reconcile_orphan_artifact(
        self: Workspace,
        job_id: UUID,
        *,
        expected_job_version: int,
        expected_worker_id: str | None = None,
    ) -> Job:
        """Recover a written historical report without asserting current snapshot freshness."""
        with self._PUBLICATION_LOCK, self.store.transaction() as connection:
            job = self._row_at(connection, job_id)
            if (
                job.version != expected_job_version
                or expected_worker_id is not None
                and expected_worker_id != job.worker_id
            ):
                return self._interrupt_row(connection, job, "JOB_OWNERSHIP_LOST")
            if job.kind != "verify":
                return job
            if job.state not in {"publishing", "running"}:
                return job
            try:
                if digest(job.input_json) != job.input_digest:
                    raise VeridirError("REPORT_IDENTITY_CONFLICT", "Job provenance tuple changed")
                path = self.root / "runs" / str(job.resource_id) / "report.json"
                data = self._read(path, limit=256 * 1024 * 1024)
                report = loads_value(data.decode())
                if not isinstance(report, dict):
                    raise VeridirError("REPORT_IDENTITY_CONFLICT", "Historical report is malformed")
                if not isinstance(job.input_json.get("report_sha256"), str) or not isinstance(
                    job.input_json.get("report_semantic_digest"), str
                ):
                    raise VeridirError(
                        "REPORT_IDENTITY_CONFLICT", "Report identity was not bound before publish"
                    )
                self._check_provenance(job.input_json, report)
                if hashlib.sha256(data).hexdigest() != job.input_json["report_sha256"]:
                    raise VeridirError("REPORT_IDENTITY_CONFLICT", "Historical report bytes differ")
                if self.semantic_digest(report) != job.input_json["report_semantic_digest"]:
                    raise VeridirError(
                        "REPORT_IDENTITY_CONFLICT", "Historical report evaluation data differs"
                    )
                if report.get("run_status") not in {"complete", "degraded"}:
                    raise VeridirError("REPORT_IDENTITY_CONFLICT", "Historical status is invalid")
            except VeridirError as error:
                if error.code == "REPORT_NOT_FOUND" and job.kind == "verify":
                    return self._queue_missing_manual_artifact(connection, job)
                return self._interrupt_row(connection, job, "REPORT_IDENTITY_CONFLICT")
            except (OSError, UnicodeError, ValueError, TypeError, KeyError):
                return self._interrupt_row(connection, job, "REPORT_IDENTITY_CONFLICT")
            ref = self.workspace_snapshot_ref(job)
            # Descriptor-only historical check: do not call the live freshness guard after a crash.
            try:
                self._row(ref)
                current = self._historical_snapshot_matches(job)
            except VeridirError:
                current = False
            stale = None if current else "vault_changed_after_publication"
            try:
                assert_candidate_approval(connection, job.input_json)
            except VeridirError as error:
                return self._interrupt_row(connection, job, error.code)
            state = "degraded" if report["run_status"] == "degraded" else "complete"
            status = int(state == "degraded")
            result = {"run_id": str(job.resource_id), "state": state}
            changed = connection.execute(
                "UPDATE jobs SET state=?,result_json=?,error_code=NULL,"
                "version=version+1,updated_at=? "
                "WHERE id=? AND version=? AND state IN ('publishing','running')",
                (state, canonical_bytes(result).decode(), self._time(), str(job.id), job.version),
            )
            if changed.rowcount != 1:
                raise VeridirError("JOB_OWNERSHIP_LOST", "Orphan commit identity changed")
            connection.execute(
                "UPDATE runs SET state=?,request_id=?,result_id=?,report_sha256=?,"
                "report_semantic_digest=?,status=?,snapshot_current=?,stale_reason=?,"
                "updated_at=? WHERE id=?",
                (
                    state,
                    report["request_id"],
                    report.get("result_id"),
                    hashlib.sha256(data).hexdigest(),
                    self.semantic_digest(report),
                    status,
                    int(current),
                    stale,
                    self._time(),
                    str(job.resource_id),
                ),
            )
            candidate_id = job.input_json.get("candidate_id")
            if candidate_id is not None:
                settle_candidate_report(
                    connection,
                    UUID(candidate_id),
                    job.resource_id,
                    report["claims"][0],
                    candidate_digest=job.input_json["candidate_digest"],
                )
            connection.execute(
                "UPDATE idempotency SET response_json=? WHERE resource_id=?",
                (canonical_bytes(result).decode(), str(job.id)),
            )
            return self._row_at(connection, job_id)

    def _historical_snapshot_matches(self: Workspace, job: Job) -> bool:
        stored = self._row(self.workspace_snapshot_ref(job))
        parent, _ = _open_chain(stored.path.parent)
        try:
            directory = os.open(
                stored.path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent
            )
        finally:
            os.close(parent)
        try:
            expected_artifacts = stored.artifacts
            if set(job.input_json["artifact_digests"]) != expected_artifacts.keys() - {
                "input.json"
            }:
                return False
            return all(
                self._file_digest(directory, name) == value
                for name, value in expected_artifacts.items()
            )
        except (OSError, VeridirError):
            return False
        finally:
            os.close(directory)

    def workspace_snapshot_ref(self, job: Job) -> SnapshotRef:
        from veridir.workspace import SnapshotRef

        return SnapshotRef(
            case_id=UUID(job.input_json["ref"]["case_id"]),
            snapshot_id=job.input_json["ref"]["snapshot_id"],
        )

    def _time(self) -> str:
        from veridir.jobs import _now

        return _now()

    def _file_digest_checked(self, path: Path) -> str:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise VeridirError("INPUT_UNSAFE", "Input is not a normal file")
            hasher = hashlib.sha256()
            while block := os.read(fd, _MIB):
                hasher.update(block)
            if _identity(info) != _identity(os.fstat(fd)):
                raise VeridirError("INPUT_CHANGED", "Input changed during hashing")
            return hasher.hexdigest()
        finally:
            os.close(fd)

    def open_snapshot(self, ref: SnapshotRef) -> AbstractContextManager[SnapshotContext]:
        return self._open_snapshot(ref)

    @contextmanager
    def _open_snapshot(self, ref: SnapshotRef) -> Iterator[SnapshotContext]:
        stored = self._row(ref)
        self.assert_snapshot_current(ref)
        bundle = load_case(stored.path / "case.db", stored.path / "audit.jsonl")
        try:
            if (
                bundle.case_db_sha256 != stored.database_sha256
                or bundle.audit_sha256 != stored.audit_sha256
            ):
                raise VeridirError("INPUT_CHANGED", "Opened snapshot differs from its registration")
            portable = (
                self._read(stored.path / "portable-manifest.json", limit=_OPTIONAL_LIMIT)
                if stored.manifest_sha256 is not None
                else None
            )
            if (
                portable is not None
                and hashlib.sha256(portable).hexdigest() != stored.manifest_sha256
            ):
                raise VeridirError("INPUT_CHANGED", "Portable manifest digest differs")
            try:
                if portable is not None:
                    loads_value(portable.decode())
                manifest = (
                    CaseManifest.model_validate_json(portable.decode(), by_alias=True)
                    if portable is not None
                    else None
                )
                bind_manifest(manifest, bundle)
            except (UnicodeError, ValidationError, VeridirError) as exc:
                raise VeridirError("INPUT_CHANGED", "Stored manifest cannot be bound") from exc
            claims = (
                self._read(stored.path / "claims.json", limit=_OPTIONAL_LIMIT)
                if stored.claims_sha256 is not None
                else None
            )
            if claims is not None and hashlib.sha256(claims).hexdigest() != stored.claims_sha256:
                raise VeridirError("INPUT_CHANGED", "Stored claim digest differs")
            from veridir.mulder import assert_input_unchanged

            assert_input_unchanged(bundle, verify_bytes=True)
            yield SnapshotContext(
                ref=ref,
                bundle=bundle,
                manifest=manifest,
                manifest_hash=stored.manifest_sha256,
                claims_bytes=claims,
            )
        except BaseException:
            bundle.close()
            raise
        else:
            bundle.close()
        finally:
            self.assert_snapshot_current(ref)


def assert_candidate_approval(connection: sqlite3.Connection, input_data: dict[str, Any]) -> None:
    candidate_id = input_data.get("candidate_id")
    if candidate_id is None:
        return
    ref = input_data["ref"]
    row = connection.execute(
        "SELECT state,case_id,snapshot_id,candidate_digest FROM proposals WHERE id=?",
        (candidate_id,),
    ).fetchone()
    decision = connection.execute(
        "SELECT state FROM receipts WHERE payload_digest=? AND step='proposal_decision' "
        "ORDER BY sequence DESC LIMIT 1",
        (candidate_id,),
    ).fetchone()
    if (
        row is None
        or decision is None
        or row["state"] != "approved"
        or decision["state"] != "approved"
        or row["case_id"] != ref["case_id"]
        or row["snapshot_id"] != ref["snapshot_id"]
        or row["candidate_digest"] != input_data.get("candidate_digest")
    ):
        raise VeridirError(
            "AGENT_VERIFICATION_INVALID", "Candidate no longer has operator approval"
        )


def settle_candidate_report(
    connection: sqlite3.Connection,
    proposal_id: UUID,
    run_id: UUID,
    evaluation: dict[str, Any],
    *,
    candidate_digest: str | None,
) -> None:
    from veridir.canonical import canonical_bytes
    from veridir.models import Claim, ClaimEvaluation

    parsed = ClaimEvaluation.model_validate(evaluation)
    row = connection.execute("SELECT * FROM proposals WHERE id=?", (str(proposal_id),)).fetchone()
    if row is None:
        raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate proposal is missing")
    candidate = Claim.model_validate(loads_value(row["candidate_claim_json"]))
    evaluation_id = (
        "sha256:"
        + hashlib.sha256(
            f"{run_id}\nclaim\n".encode() + canonical_bytes(parsed.model_dump(mode="json"))
        ).hexdigest()
    )
    if (
        parsed.claim_id != candidate.claim_id
        or candidate_digest is not None
        and row["candidate_digest"] != candidate_digest
    ):
        raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate proposal identity differs")
    if row["state"] == "approved":
        connection.execute(
            "UPDATE proposals SET state=?,evaluation_id=?,evaluation_status='complete',"
            "associated_run_id=?,updated_at=? WHERE id=? AND state='approved'",
            (parsed.verdict, evaluation_id, str(run_id), _timestamp(), str(proposal_id)),
        )
    elif (
        row["associated_run_id"] != str(run_id)
        or row["evaluation_id"] != evaluation_id
        or row["state"] != parsed.verdict
    ):
        raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate settlement identity differs")


def _validate_snapshot_windows(window: Any, source: Any) -> None:
    validate_window_record(window, source)
