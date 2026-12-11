import ipaddress
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from pydantic import Field

from veridir.models import StrictModel


def default_root() -> Path:
    configured = os.environ.get("VERIDIR_HOME")
    root = (
        Path(configured)
        if configured is not None
        else Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "veridir"
    )
    if not root.is_absolute():
        raise ValueError("VERIDIR_HOME must be an absolute path")
    return root


def _loopback(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("listen host must be a numeric loopback IP address") from exc
    if not address.is_loopback:
        raise ValueError("listen host must be a numeric loopback IP address")
    return value


Host = Annotated[str, Field(min_length=1), Field(validate_default=True)]


class Settings(StrictModel):
    root: Path
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    operator_root: Path | None = None
    provider_origin: str | None = None
    provider_model: str | None = None
    api_key: str | None = Field(default=None, repr=False, exclude=True)
    worker_enabled: bool = True
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)

    def model_post_init(self, __context: object, /) -> None:
        self.host = _loopback(self.host)
        if not self.root.is_absolute():
            raise ValueError("control root must be absolute")
        if self.operator_root is not None and not self.operator_root.is_absolute():
            raise ValueError("operator root must be absolute")
        provider_values = (self.provider_origin, self.provider_model, self.api_key)
        if any(value is not None for value in provider_values):
            if not all(provider_values) or self.provider_origin is None:
                raise ValueError(
                    "provider origin, model and credential must be configured together"
                )
            from veridir.errors import VeridirError
            from veridir.providers.structured import secure_url

            # Import-lazy: core CLI verification has no server provider dependency.
            try:
                secure_url(self.provider_origin)
            except VeridirError as exc:
                raise ValueError("provider origin is not allowed") from exc
