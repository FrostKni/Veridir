import os
import tempfile
from pathlib import Path

from veridir.errors import VeridirError


def safe_output_target(
    out: Path, protected_inputs: list[Path], evidence_roots: list[Path] | None = None
) -> None:
    try:
        target = out.resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        directory = target.parent.resolve(strict=True)
        if not directory.is_dir():
            raise VeridirError("OUTPUT_UNSAFE", "Output parent is not a directory")
        protected = [path.resolve(strict=True) for path in protected_inputs]
        roots = {root.resolve(strict=True) for root in evidence_roots or []}
        if any(directory == root or root in directory.parents for root in roots):
            raise VeridirError(
                "OUTPUT_UNSAFE", "Report cannot be written inside a real evidence root"
            )
        for path in protected:
            if target == path or (out.exists() and os.path.samefile(out, path)):
                raise VeridirError(
                    "OUTPUT_UNSAFE", "Report output must not alias an input artifact"
                )
    except FileNotFoundError as exc:
        raise VeridirError("OUTPUT_UNSAFE", "Protected input no longer exists") from exc
    except OSError as exc:
        raise VeridirError("OUTPUT_UNSAFE", "Output path cannot be safely inspected") from exc


def atomic_report(
    out: Path, data: bytes, protected_inputs: list[Path], evidence_roots: list[Path] | None = None
) -> None:
    safe_output_target(out, protected_inputs, evidence_roots)
    target = out.resolve()
    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # Repeat identity checks at the point of risk: target races cannot overwrite an input.
        for path in protected_inputs:
            if os.path.samefile(temporary, path) or (
                target.exists() and os.path.samefile(target, path)
            ):
                raise VeridirError("OUTPUT_UNSAFE", "Output collides with protected input")
        os.replace(temporary, target)
        temporary = None
        directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except VeridirError:
        raise
    except OSError as exc:
        raise VeridirError(
            "OUTPUT_UNWRITABLE", "Report output cannot be written atomically"
        ) from exc
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
