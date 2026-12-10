import contextlib
import os
import secrets
import stat
from pathlib import Path

from veridir.errors import VeridirError


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _open_chain(directory: Path) -> tuple[int, list[tuple[int, int]]]:
    """Resolve only lexical dots; never accept a symlinked parent component."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    identities: list[tuple[int, int]] = []
    try:
        for component in Path(os.path.abspath(directory)).parts[1:]:
            next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            identities.append(_identity(os.fstat(next_fd)))
            os.close(fd)
            fd = next_fd
        return fd, identities
    except OSError as exc:
        os.close(fd)
        raise VeridirError("OUTPUT_UNSAFE", "Output parent includes an unsafe link") from exc


def _validate(
    out: Path,
    protected_inputs: list[Path],
    evidence_roots: list[Path] | None,
) -> tuple[int, str]:
    target = Path(os.path.abspath(out))
    protected: list[tuple[int, int]] = []
    for path in protected_inputs:
        try:
            info = path.stat()
        except OSError as exc:
            raise VeridirError("OUTPUT_UNSAFE", "Protected input cannot be inspected") from exc
        if not stat.S_ISREG(info.st_mode):
            raise VeridirError("OUTPUT_UNSAFE", "Protected inputs must be regular files")
        protected.append(_identity(info))
    root_ids: list[tuple[int, int]] = []
    for item in evidence_roots or []:
        try:
            fd, _ = _open_chain(Path(os.path.abspath(item)))
            root_ids.append(_identity(os.fstat(fd)))
            os.close(fd)
        except OSError as exc:
            raise VeridirError("OUTPUT_UNSAFE", "Evidence root cannot be inspected") from exc
    directory = target.parent
    try:
        directory.mkdir(parents=True, exist_ok=True)
        fd, identities = _open_chain(directory)
    except OSError as exc:
        raise VeridirError("OUTPUT_UNSAFE", "Output parent cannot be inspected") from exc
    if any(root in identities for root in root_ids):
        os.close(fd)
        raise VeridirError("OUTPUT_UNSAFE", "Report cannot be written inside a real evidence root")
    try:
        info = os.stat(target.name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return fd, target.name
    except OSError as exc:
        os.close(fd)
        raise VeridirError("OUTPUT_UNSAFE", "Output path is not a regular file") from exc
    if not stat.S_ISREG(info.st_mode) or _identity(info) in protected:
        os.close(fd)
        raise VeridirError("OUTPUT_UNSAFE", "Report output collides with a protected input")
    return fd, target.name


def safe_output_target(
    out: Path, protected_inputs: list[Path], evidence_roots: list[Path] | None = None
) -> None:
    fd, _ = _validate(out, protected_inputs, evidence_roots)
    os.close(fd)


def atomic_report(
    out: Path, data: bytes, protected_inputs: list[Path], evidence_roots: list[Path] | None = None
) -> None:
    fd, filename = _validate(out, protected_inputs, evidence_roots)
    temporary: str | None = None
    try:
        temporary = f".{filename}.{secrets.token_hex(12)}.tmp"
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=fd,
        )
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        protected: list[tuple[int, int]] = []
        for path in protected_inputs:
            info = path.stat()
            protected.append(_identity(info))
        with contextlib.suppress(FileNotFoundError):
            destination = os.stat(filename, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(destination.st_mode) or _identity(destination) in protected:
                raise VeridirError("OUTPUT_UNSAFE", "Output path changed to an unsafe artifact")
        os.replace(temporary, filename, src_dir_fd=fd, dst_dir_fd=fd)
        temporary = None
        os.fsync(fd)
    except VeridirError:
        raise
    except OSError as exc:
        raise VeridirError("OUTPUT_UNWRITABLE", "Report output cannot be written safely") from exc
    finally:
        if temporary is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary, dir_fd=fd)
        os.close(fd)
