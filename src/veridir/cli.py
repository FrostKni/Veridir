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
