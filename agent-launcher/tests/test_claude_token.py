"""tether claude-token: register, show and delete one's own Claude seat token (servers with CLAUDE_AUTH=seat)."""
import json

import httpx
from click.testing import CliRunner

import tether_launcher.cli as cli

SEAT = "sk-ant-oat01-" + "k" * 40


class Api:
    def __init__(self, monkeypatch, tmp_path, registered=False, mode="seat"):
        self.requests, self.registered, self.mode = [], registered, mode
        monkeypatch.setattr(cli, "HOME", tmp_path)
        monkeypatch.setattr(cli, "TOKEN_FILE", tmp_path / "token.json")
        monkeypatch.setattr(cli, "MANAGED_CONFIG", tmp_path / "none.json")
        monkeypatch.setenv("TETHER_TOKEN", "dev:kim")
        monkeypatch.setenv("TETHER_ORCHESTRATOR", "https://192.168.1.27")
        monkeypatch.setattr(cli, "http", lambda timeout=10: httpx.Client(transport=httpx.MockTransport(self.handle)))

    def handle(self, req):
        self.requests.append(req)
        assert req.url.path == "/v1/claude/seat-token" and req.headers["authorization"] == "Bearer dev:kim"
        if req.method == "PUT":
            return httpx.Response(200, json={"user_id": "kim", "fingerprint": "05114cea5bcb", "updated_at": "x"})
        if req.method == "DELETE":
            return httpx.Response(200, json={"deleted": True})
        body = {"claude_auth": self.mode, "registered": self.registered}
        if self.registered:
            body.update(fingerprint="05114cea5bcb", updated_at="2026-12-14T09:00:00+00:00")
        return httpx.Response(200, json=body)


def test_register_from_stdin_never_echoes_the_token(monkeypatch, tmp_path):
    a = Api(monkeypatch, tmp_path)
    r = CliRunner().invoke(cli.cli, ["claude-token"], input=SEAT + "\n")
    assert r.exit_code == 0, r.output
    assert json.loads(a.requests[0].content) == {"token": SEAT} and SEAT not in r.output and "05114cea5bcb" in r.output


def test_api_keys_are_refused_before_sending(monkeypatch, tmp_path):
    a = Api(monkeypatch, tmp_path)
    r = CliRunner().invoke(cli.cli, ["claude-token"], input="sk-ant-api03-" + "a" * 40)
    assert r.exit_code != 0 and "not a seat token" in r.output and not a.requests


def test_status_and_remove(monkeypatch, tmp_path):
    Api(monkeypatch, tmp_path, registered=True)
    assert "fingerprint 05114cea5bcb" in CliRunner().invoke(cli.cli, ["claude-token", "--status"]).output
    a = Api(monkeypatch, tmp_path, mode="key")
    assert "company API key" in CliRunner().invoke(cli.cli, ["claude-token", "--status"]).output
    r = CliRunner().invoke(cli.cli, ["claude-token", "--remove"])
    assert r.exit_code == 0 and a.requests[-1].method == "DELETE"
