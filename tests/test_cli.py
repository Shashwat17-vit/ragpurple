from typer.testing import CliRunner

from ragcanary.cli import app

runner = CliRunner()


def test_help_lists_all_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for name in ("scan", "attack", "report"):
        assert name in result.output