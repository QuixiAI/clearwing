"""Tests for Phase 1 streamlined CLI, TUI, Doctor, and Web UX improvements."""

from __future__ import annotations

import argparse
from unittest.mock import MagicMock

import pytest
import yaml

from clearwing.ui.cli import CLI
from clearwing.ui.commands import config as config_cmd
from clearwing.ui.commands import doctor as doctor_cmd
from clearwing.ui.commands import interactive as interactive_cmd
from clearwing.ui.tui.app import suggest_slash_command
from clearwing.ui.tui.components.activity_feed import ActivityFeed
from clearwing.ui.tui.screens.approval_screen import ApprovalDecision


def test_cli_help_has_command_groups():
    cli = CLI()
    help_text = cli._create_parser().format_help()
    assert "Setup & Diagnostics:" in help_text
    assert "Interactive & Autonomous:" in help_text
    assert "SourceHunt & Disclosure:" in help_text


def test_config_set_persists_targeted_yaml(tmp_path):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("existing: true\n", encoding="utf-8")

    config_cmd._merge_persist_key(cfg_path, ["scanning", "timeout"], 5)
    saved = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert saved == {"existing": True, "scanning": {"timeout": 5}}
    assert config_cmd._coerce_value("true") is True
    assert config_cmd._coerce_value("42") == 42
    assert config_cmd._coerce_value("3.5") == 3.5
    assert config_cmd._coerce_value("hello") == "hello"


def test_interactive_preflight_respects_config_yaml(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("CLEARWING_BASE_URL", raising=False)
    monkeypatch.delenv("CLEARWING_API_KEY", raising=False)

    cli = MagicMock()
    cli.config.get_provider_section.return_value = {
        "base_url": "https://openrouter.ai/api/v1",
        "api_key": "sk-or-test-key-1234567890",
        "model": "anthropic/claude-sonnet-4-6",
    }
    args = argparse.Namespace(model=None, base_url=None, api_key=None, target=None)
    assert interactive_cmd._preflight_check(cli, args) is True


def test_doctor_deep_runtime_section(tmp_path, monkeypatch):
    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path))
    cli = MagicMock()
    cli.config.get_provider_section.return_value = {}
    cli.config.get_providers_config.return_value = {}

    section = doctor_cmd._check_deep_runtime(cli)
    assert section.title == "Deep runtime"
    names = [c.name for c in section.checks]
    assert "Skills catalog" in names
    assert "Evidence store" in names
    assert "Isolation self-test" in names
    assert "Role routing" in names


def test_tui_slash_command_suggestions_and_approval_decision():
    assert suggest_slash_command("/statu") == "/status"
    assert suggest_slash_command("/paus") == "/pause"
    assert suggest_slash_command("/transcrpt") == "/transcript"
    assert suggest_slash_command("/zzzzzzzz") is None

    assert ApprovalDecision(action="allow").approved is True
    assert ApprovalDecision(action="redirect", redirect_args={"command": "ls"}).approved is True
    assert ApprovalDecision(action="deny", reason="unsafe").approved is False


def test_activity_feed_prompt_mode_collapses_readonly_tools():
    feed = ActivityFeed()
    written: list[object] = []
    feed.write = lambda obj: written.append(obj)  # type: ignore[method-assign]

    feed.add_tool_start("read_source_file", {"file": "a.py"})
    feed.add_tool_start("grep_source", {"pattern": "foo"})
    assert len(written) == 0  # collapsed in prompt mode

    feed.add_message("Done", "success")
    assert len(written) == 2
    assert "2 read/search tool call(s)" in str(written[0])

    feed.set_transcript_mode(True)
    written.clear()
    feed.add_tool_start("read_source_file", {"file": "b.py"})
    assert len(written) == 1


def test_web_setup_unlocks_operator_and_control_routes(monkeypatch, tmp_path):
    fastapi = pytest.importorskip("fastapi")
    _ = fastapi
    from fastapi.testclient import TestClient

    from clearwing.ui.web.app import create_app

    monkeypatch.delenv("CLEARWING_WEB_API_KEY", raising=False)
    app = create_app(state_dir=tmp_path / "web")
    client = TestClient(app)

    # Before setup: 503
    assert client.post("/api/operate", json={"target": "10.0.0.1", "goals": ["g"]}).status_code == 503

    # Complete setup using the issued one-time setup token
    setup_token = app.state.setup_manager.setup_token
    setup_resp = client.post(
        "/api/auth/setup",
        json={"setup_token": setup_token, "username": "admin", "password": "strong-password-123"},
    )
    assert setup_resp.status_code == 200
    jwt_token = setup_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {jwt_token}"}

    # After setup (NO server restart!): /api/operate is unlocked
    op_resp = client.post(
        "/api/operate",
        json={"target": "10.0.0.1", "goals": ["Scan"]},
        headers=headers,
    )
    assert op_resp.status_code == 200
    sid = op_resp.json()["session_id"]

    # Pause, resume, approve, message, cancel all work
    assert client.post(f"/api/operate/{sid}/pause", headers=headers).json()["status"] == "paused"
    assert client.post(f"/api/operate/{sid}/resume", headers=headers).json()["status"] == "running"
    msg_resp = client.post(
        f"/api/sessions/{sid}/message",
        json={"content": "Check @[asset#1]"},
        headers=headers,
    )
    assert msg_resp.status_code == 200
    assert msg_resp.json()["mentions"] == [{"kind": "asset", "record_id": "1"}]

    appr_resp = client.post(
        f"/api/sessions/{sid}/approve",
        json={"action": "redirect", "redirect_args": {"command": "id"}},
        headers=headers,
    )
    assert appr_resp.status_code == 200
    assert appr_resp.json()["approved"] is True

    assert client.post(f"/api/operate/{sid}/cancel", headers=headers).json()["status"] == "cancelled"
