from control_kernel.tool_risk import (
    is_unrestricted_shell,
    risk_report,
    tools_risk,
)


def test_bare_bash_is_critical() -> None:
    assert is_unrestricted_shell("bash")
    assert is_unrestricted_shell("Bash")
    assert is_unrestricted_shell("hermes:bash")
    assert is_unrestricted_shell("run_terminal_cmd")
    assert tools_risk(["bash"]) == "critical"
    report = risk_report(["bash"])
    assert report["unrestricted_shell"] == ["bash"]
    assert report["prefer"] == "bash:<program>"


def test_program_scoped_bash_is_standard() -> None:
    assert not is_unrestricted_shell("bash:git")
    assert not is_unrestricted_shell("bash:pytest")
    assert not is_unrestricted_shell("hermes:bash:git")
    assert tools_risk(["bash:git", "read_file"]) == "standard"
    assert risk_report(["bash:git"])["prefer"] is None


def test_mixed_list_is_critical() -> None:
    assert tools_risk(["bash:git", "bash"]) == "critical"
    assert risk_report(["shell", "bash:git"])["unrestricted_shell"] == ["shell"]
