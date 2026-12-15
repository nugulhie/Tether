"""tether codex-login: sign in to ChatGPT in a throwaway Codex home and register that login (servers with CODEX_AUTH=seat)."""
import json
import os
import subprocess
from pathlib import Path

import httpx
from click.testing import CliRunner

import tether_launcher.cli as cli

TOKENS = {"access_token": "eyJ-access-kim", "refresh_token": "rt-kim-secret", "id_token": "eyJ-id", "account_id": "ws-co"}
SEAT = {"user_id": "kim", "fingerprint": "a1b2c3d4e5f6", "workspace": "ws-co", "plan": "business",
        "refreshed_at": "2026-12-15T09:00:00+00:00", "needs_login": None}


class Server:
    def __init__(self, monkeypatch, tmp_path, registered=False, mode="seat", needs_login=None):
        self.requests, self.registered, self.mode, self.needs_login = [], registered, mode, needs_login
        monkeypatch.setattr(cli, "HOME", tmp_path)
        monkeypatch.setattr(cli, "TOKEN_FILE", tmp_path / "token.json")
        monkeypatch.setattr(cli, "MANAGED_CONFIG", tmp_path / "none.json")
        monkeypatch.setenv("TETHER_TOKEN", "dev:kim")
        monkeypatch.setenv("TETHER_ORCHESTRATOR", "https://192.168.1.27")
        monkeypatch.setattr(cli, "http", lambda timeout=10: httpx.Client(transport=httpx.MockTransport(self.handle)))

    def handle(self, req):
        self.requests.append(req)
        assert req.url.path == "/v1/codex/seat" and req.headers["authorization"] == "Bearer dev:kim"
        if req.method == "PUT":
            return httpx.Response(200, json=SEAT)
        if req.method == "DELETE":
            return httpx.Response(200, json={"deleted": True, "revoked_at_openai": True})
        body = {"codex_auth": self.mode, "registered": self.registered}
        if self.registered:
            body.update(SEAT, needs_login=self.needs_login)
        return httpx.Response(200, json=body)


class FakeCodex:
    """`codex login`: writes auth.json into $CODEX_HOME, as Codex does with file storage."""

    def __init__(self, monkeypatch, tokens=TOKENS, returncode=0):
        self.runs, self.tokens, self.returncode = [], tokens, returncode
        monkeypatch.setattr(cli.shutil, "which", lambda name: "/opt/homebrew/bin/codex" if name == "codex" else None)
        monkeypatch.setattr(cli.subprocess, "run", self.run)

    def run(self, argv, env):
        home = Path(env["CODEX_HOME"])
        self.runs.append({"argv": argv, "home": home, "config": (home / "config.toml").read_text(), "mode": oct(os.stat(home).st_mode & 0o777)})
        if self.tokens is not None:
            (home / "auth.json").write_text(json.dumps({"auth_mode": "chatgpt", "tokens": self.tokens}))
        return subprocess.CompletedProcess(argv, self.returncode)


def test_login_is_sent_once_and_the_local_copy_is_gone(monkeypatch, tmp_path):
    s, codex = Server(monkeypatch, tmp_path), FakeCodex(monkeypatch)
    r = CliRunner().invoke(cli.cli, ["codex-login", "--device-auth"])
    assert r.exit_code == 0, r.output
    run = codex.runs[0]
    assert run["argv"] == ["/opt/homebrew/bin/codex", "login", "--device-auth"]
    assert 'cli_auth_credentials_store = "file"' in run["config"] and run["mode"] == "0o700"
    assert run["home"] != Path.home() / ".codex" and not run["home"].exists()  # a throwaway home, removed
    put = s.requests[-1]
    assert put.method == "PUT" and json.loads(put.content) == {k: TOKENS[k] for k in ("access_token", "refresh_token", "id_token")}
    assert "rt-kim-secret" not in r.output and "eyJ" not in r.output
    assert "plan business" in r.output and "a1b2c3d4e5f6" in r.output


def test_an_api_key_login_is_refused_before_sending(monkeypatch, tmp_path):
    s, _ = Server(monkeypatch, tmp_path), FakeCodex(monkeypatch, tokens=None)
    r = CliRunner().invoke(cli.cli, ["codex-login"])
    assert r.exit_code != 0 and "ChatGPT" in r.output and all(q.method == "GET" for q in s.requests)


def test_failed_sign_in_and_missing_codex(monkeypatch, tmp_path):
    s, _ = Server(monkeypatch, tmp_path), FakeCodex(monkeypatch, returncode=1)
    r = CliRunner().invoke(cli.cli, ["codex-login"])
    assert r.exit_code != 0 and "did not finish" in r.output and all(q.method == "GET" for q in s.requests)
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    assert "not installed" in CliRunner().invoke(cli.cli, ["codex-login"]).output


def test_status_remove_and_key_mode(monkeypatch, tmp_path):
    Server(monkeypatch, tmp_path, registered=True, needs_login="refresh_token_reused")
    out = CliRunner().invoke(cli.cli, ["codex-login", "--status"]).output
    assert "workspace ws-co" in out and "refresh_token_reused" in out and "codex-login` again" in out
    s = Server(monkeypatch, tmp_path, registered=True)
    r = CliRunner().invoke(cli.cli, ["codex-login", "--remove"])
    assert r.exit_code == 0 and "revoked at OpenAI" in r.output and s.requests[-1].method == "DELETE"
    codex = FakeCodex(monkeypatch)
    Server(monkeypatch, tmp_path, mode="key")
    assert "company API key" in CliRunner().invoke(cli.cli, ["codex-login"]).output and not codex.runs
