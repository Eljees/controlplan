import pytest

from agentctl.cli import main


def test_status_help_shows_where_to_pass_each_option(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["status", "--help"])

    assert exc.value.code == 0
    output = capsys.readouterr()
    assert output.err == ""
    lines = [line.strip() for line in output.out.splitlines()]
    assert "controlplan status" in lines
    assert "controlplan --root ./project/.agentcontrol status" in lines
    assert "controlplan status --agentd-url" in output.out
