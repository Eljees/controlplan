from __future__ import annotations

import json
from pathlib import Path

from agentctl.appgraph import extract_application_graph, reconcile_application_contract
from agentctl.cli import main

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"
APP_CONTRACT = Path(__file__).resolve().parents[2] / "contracts" / "application.yaml"


def _write_sample_app(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "models.py").write_text(
        "from dataclasses import dataclass\n"
        "from pydantic import BaseModel\n"
        "\n"
        "@dataclass\n"
        "class Account:\n"
        "    id: str\n"
        "\n"
        "class UserModel(BaseModel):\n"
        "    email: str\n",
        encoding="utf-8",
    )
    (root / "billing_service.py").write_text(
        "import os\n"
        "import httpx\n"
        "\n"
        "class BillingService:\n"
        "    def charge(self):\n"
        "        httpx.post('https://pay.example/charge')\n"
        "        return os.getenv('STRIPE_KEY')\n"
        "\n"
        "def add_middleware(app):\n"
        "    app.add_middleware(AuthMiddleware)\n"
        "\n"
        "class AuthMiddleware:\n"
        "    pass\n",
        encoding="utf-8",
    )
    (root / "test_billing.py").write_text(
        "def test_charge_fails_closed():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    return root


def test_vibe_app_graph_includes_fact_kinds() -> None:
    graph = extract_application_graph(APP)
    assert "password-reset" in graph["workflows"]
    facts = graph["facts"]
    assert {item["name"] for item in facts["models"]} >= {"VibeApp"}
    for kind in (
        "models",
        "services",
        "middleware",
        "dependencies",
        "externals",
        "config",
        "tests",
        "auth_boundaries",
        "endpoints",
    ):
        assert kind in facts


def test_extracts_deterministic_repo_facts(tmp_path: Path) -> None:
    app = _write_sample_app(tmp_path / "app")
    facts = extract_application_graph(app)["facts"]
    assert {item["name"] for item in facts["models"]} >= {"Account", "UserModel"}
    assert any(item["name"] == "BillingService" for item in facts["services"])
    assert any(item["name"] == "AuthMiddleware" for item in facts["middleware"])
    assert "httpx" in {item["name"] for item in facts["dependencies"]}
    assert any(item["name"] == "httpx" for item in facts["externals"])
    assert facts["config"]
    assert any(Path(item["file"]).name == "test_billing.py" for item in facts["tests"])


def test_reconcile_writes_facts_json(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    code = main(
        [
            "--root",
            str(root),
            "reconcile",
            str(APP_CONTRACT),
            "--app",
            str(APP),
        ]
    )
    assert code == 1
    payload = json.loads((root / "application-graph.json").read_text(encoding="utf-8"))
    assert "facts" in payload
    assert "VibeApp" in {item["name"] for item in payload["facts"]["models"]}


def test_cli_graph_prints_facts(tmp_path: Path, capsys) -> None:
    app = _write_sample_app(tmp_path / "app")
    assert main(["graph", "--app", str(app)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["facts"]["models"]
    assert out["source"] == "ast"
