import os
import webbrowser
from collections.abc import Callable
from importlib import import_module
from pathlib import Path
from typing import cast

import click

from veridir.errors import VeridirError


@click.group()
def cli() -> None:
    """Verify claims against stored evidence without modifying inputs."""


@cli.command()
@click.option("--case", "case_db", type=click.Path(path_type=Path), required=True)
@click.option("--audit", "audit_jsonl", type=click.Path(path_type=Path), required=True)
@click.option("--out", type=click.Path(path_type=Path), required=True)
@click.option("--provider", type=click.Choice(["manual", "openai-compatible"]), default="manual")
@click.option("--claims", type=click.Path(path_type=Path))
@click.option("--base-url")
@click.option("--model-name")
@click.option("--manifest", type=click.Path(path_type=Path))
@click.option("--run-id")
@click.option("--counterfactual", is_flag=True)
def verify(
    case_db: Path,
    audit_jsonl: Path,
    out: Path,
    provider: str,
    claims: Path | None,
    base_url: str | None,
    model_name: str | None,
    manifest: Path | None,
    run_id: str | None,
    counterfactual: bool,
) -> None:
    """Verify a read-only Mulder case snapshot."""
    verify_case = cast(Callable[..., int], import_module("veridir.report").verify_case)

    try:
        status = verify_case(
            case_db=case_db,
            audit_jsonl=audit_jsonl,
            out=out,
            provider=provider,
            claims=claims,
            base_url=base_url,
            model_name=model_name,
            manifest=manifest,
            run_id=run_id,
            counterfactual=counterfactual,
        )
    except VeridirError as exc:
        error_status = {"OUTPUT_UNSAFE": 5, "OUTPUT_UNWRITABLE": 5}.get(exc.code)
        if error_status is None:
            error_status = (
                4 if exc.code.startswith("provider_") or exc.code == "context_limit_exceeded" else 3
            )
        click.echo(f"{exc.code}: {exc.message}", err=True)
        raise click.exceptions.Exit(error_status) from exc
    raise click.exceptions.Exit(status)


@cli.command()
@click.option("--spec", "spec_path", type=click.Path(path_type=Path), required=True)
@click.option("--out", type=click.Path(path_type=Path), required=True)
def benchmark(spec_path: Path, out: Path) -> None:
    """Compare deterministic verification against independently authored expectations."""
    if not spec_path.is_absolute():
        raise click.exceptions.Exit(2)
    try:
        run_benchmark = cast(Callable[..., int], import_module("veridir.benchmark").write_benchmark)
        status = run_benchmark(spec_path, out)
    except VeridirError as exc:
        click.echo(f"{exc.code}: {exc.message}", err=True)
        raise click.exceptions.Exit(5 if exc.code == "OUTPUT_UNSAFE" else 3) from exc
    raise click.exceptions.Exit(status)


@cli.command()
@click.option("--root", type=click.Path(path_type=Path))
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8000, type=click.IntRange(1, 65535), show_default=True)
@click.option("--open", "open_browser", is_flag=True)
@click.option("--provider-origin")
@click.option("--provider-model")
def serve(
    root: Path | None,
    host: str,
    port: int,
    open_browser: bool,
    provider_origin: str | None,
    provider_model: str | None,
) -> None:
    """Serve the authenticated workbench on one numeric loopback address."""
    # Load server modules only after Click accepts this command; verify stays lightweight.
    import uvicorn
    from pydantic import ValidationError

    from veridir.auth import AuthService
    from veridir.settings import Settings, default_root
    from veridir.web.app import create_app

    try:
        settings = Settings(
            root=root if root is not None else default_root(),
            host=host,
            port=port,
            operator_root=root.parent if root is not None else None,
            provider_origin=provider_origin,
            provider_model=provider_model,
            api_key=os.environ.get("VERIDIR_API_KEY"),
        )
    except (ValueError, ValidationError) as exc:
        raise click.ClickException("Server configuration is invalid") from exc
    # Settings validates a numeric loopback before importing/creating a Uvicorn server.
    try:
        with AuthService.create_workspace(settings) as auth:
            token = auth.bootstrap()
        if token is not None:
            click.echo(f"Bootstrap token: {token}")
        url = f"http://{host}:{port}" if ":" not in host else f"http://[{host}]:{port}"
        click.echo(url)
        app = create_app(settings)
        if open_browser:
            webbrowser.open(url)
        uvicorn.run(
            app,
            host=host,
            port=port,
            reload=False,
            workers=1,
            access_log=False,
            proxy_headers=False,
        )
        app.state.auth.close()
    except VeridirError as exc:
        raise click.ClickException("Workspace could not be initialized") from exc
