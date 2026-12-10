from click.testing import CliRunner

from veridir import __version__
from veridir.cli import cli


def test_help_lists_verify() -> None:
    result = CliRunner().invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "verify" in result.output
    assert __version__ == "0.1.0"
