import copy
from pathlib import Path

import pytest
import yaml

from policy_compiler import PolicyError, compile_policy, policy_hash
from policy_compiler.compiler import BASELINE_READ_ONLY, BASELINE_READ_WRITE
from policy_compiler.bundle import document

BASE = document(yaml.safe_load((Path(__file__).parents[3] / "policies" / "backend-dev.yaml").read_text()))


def policy(**changes):
    p = copy.deepcopy(BASE)
    p.update(changes)
    return p


def test_compiles_filesystem_with_workspace_first_and_deduped():
    p = policy(filesystem={"read_only": ["/usr", "/usr"], "read_write": ["/workspace", "/tmp"]})
    fs = compile_policy(p)["filesystem_policy"]
    assert fs["read_only"] == ["/usr", *[x for x in BASELINE_READ_ONLY if x != "/usr"]]
    assert fs["read_write"] == ["/workspace", "/tmp", "/dev/null"]
    assert fs["include_workdir"] is False


def supervisor_enrich(fs):
    """OpenShell v0.1.9 enrich_proto_baseline_paths (openshell-supervisor), every path present."""
    ro, rw = list(fs["read_only"]), list(fs["read_write"])
    for x in ["/usr", "/lib", "/etc", "/app", "/var/log", "/proc", "/dev/urandom"]:
        if x not in ro and x not in rw:
            ro.append(x)
    for x in ["/tmp", "/dev/null"]:
        if x not in rw and x not in ro:
            rw.append(x)
    return {**fs, "read_only": ro, "read_write": rw}


@pytest.mark.parametrize("fs", [{"read_only": ["/usr"]}, {"read_only": ["/opt/tools", "/tmp"], "read_write": ["/etc"]},
                                {"read_only": ["/usr", "/lib", "/proc", "/dev/urandom", "/etc", "/var/log"], "read_write": ["/tmp", "/dev/null"]}])
def test_supervisor_baseline_enrichment_is_a_no_op(fs):
    """The supervisor saves an enriched policy back with UpdateConfig; the interceptor accepts only the issued
    one, so the compiled policy must already contain every baseline path."""
    compiled = compile_policy(policy(filesystem=fs))["filesystem_policy"]
    assert supervisor_enrich(compiled) == compiled
    assert (BASELINE_READ_ONLY, BASELINE_READ_WRITE) == (("/usr", "/lib", "/etc", "/app", "/var/log", "/proc", "/dev/urandom"), ("/tmp", "/dev/null"))


def test_baseline_never_changes_the_access_of_a_listed_path():
    fs = compile_policy(policy(filesystem={"read_only": ["/tmp"], "read_write": ["/etc"]}))["filesystem_policy"]
    assert "/tmp" in fs["read_only"] and "/tmp" not in fs["read_write"]
    assert "/etc" in fs["read_write"] and "/etc" not in fs["read_only"]


def test_runs_as_unprivileged_sandbox_user():
    assert compile_policy(BASE)["process"] == {"run_as_user": "sandbox", "run_as_group": "sandbox"}


@pytest.mark.parametrize("host", ["api.anthropic.com", "claude.ai", "api.openai.com", "chatgpt.com", "generativelanguage.googleapis.com", "openrouter.ai"])
def test_rejects_direct_model_hosts(host):
    with pytest.raises(PolicyError, match="model provider"):
        compile_policy(policy(network={"allow": [host]}))


def test_github_requires_org():
    with pytest.raises(PolicyError, match="github.org"):
        compile_policy(policy(github={"permissions": {"contents": "read"}}))


def test_network_rule_per_host_with_binaries():
    rules = compile_policy(BASE)["network_policies"]
    assert [r["endpoints"][0]["host"] for r in rules.values()] == BASE["network"]["allow"]
    assert all(r["binaries"] == [{"path": b} for b in BASE["network_binaries"]] for r in rules.values())


def test_rejects_denied_process_in_network_binaries():
    with pytest.raises(PolicyError, match="kubectl"):
        compile_policy(policy(network_binaries=["/usr/bin/git", "/usr/local/bin/kubectl"]))


def test_rejects_hosts_without_binaries():
    with pytest.raises(PolicyError, match="network_binaries"):
        compile_policy(policy(network_binaries=[]))


@pytest.mark.parametrize("host", ["https://github.com", "github.com:443", "*.github.com", ""])
def test_rejects_non_hostname_entries(host):
    with pytest.raises(PolicyError):
        compile_policy(policy(network={"allow": [host]}))


@pytest.mark.parametrize("rw", ["/", "//", "relative/path"])
def test_rejects_bad_read_write(rw):
    with pytest.raises(PolicyError):
        compile_policy(policy(filesystem={"read_only": ["/usr"], "read_write": [rw]}))


def test_hash_is_stable_and_policy_sensitive():
    a = compile_policy(BASE)
    assert policy_hash(a) == policy_hash(compile_policy(copy.deepcopy(BASE)))
    assert policy_hash(a) != policy_hash(compile_policy(policy(network={"allow": ["github.com"]})))


@pytest.mark.parametrize("aws", [
    {"role": "AIAgentDevelopmentRole"},
    {"role": "arn:aws:iam::123:role/x"},
    {"role": None, "duration_seconds": 60},
])
def test_rejects_bad_aws_grant(aws):
    with pytest.raises(PolicyError):
        compile_policy(policy(aws=aws))


def test_accepts_role_arn():
    compile_policy(policy(aws={"role": "arn:aws:iam::123456789012:role/AIAgentDevelopmentRole", "duration_seconds": 3600}))


@pytest.mark.parametrize("perms", [{"contents": "admin"}, {"administration": "read"}])
def test_rejects_bad_github_grant(perms):
    with pytest.raises(PolicyError):
        compile_policy(policy(github={"permissions": perms}))


@pytest.mark.parametrize("llm", [
    {"anthropic": {"models": []}},
    {"anthropic": {}},
    {"openai": {"models": [""]}},
    {"gemini": {"models": ["x"]}},
    {"max_requests_per_minute": 0},
    {"max_concurrent_requests": 0},
    {"max_concurrent_requests": True},
    {"daily_limits": {}},
    {"daily_limits": {"requests": 0}},
    {"daily_limits": {"tokens": "1000"}},
    {"daily_limits": {"cost": 10}},
    {"daily_limits": {"gemini": {"tokens": 10}}},
    {"daily_limits": {"anthropic": {}}},
    {"daily_limits": {"anthropic": {"dollars": 5}}},
    {"daily_limits": {"local": {"requests": -1}}},
])
def test_rejects_bad_llm_grant(llm):
    with pytest.raises(PolicyError):
        compile_policy(policy(llm=llm))


def test_accepts_usage_limits():
    llm = {"anthropic": {"models": ["claude-*"]}, "max_concurrent_requests": 4,
           "daily_limits": {"requests": 2000, "tokens": 5_000_000, "anthropic": {"tokens": 1_000_000}, "local": {"requests": 500}}}
    compile_policy(policy(llm=llm))


def test_registries_default_to_read_only():
    eps = [r["endpoints"][0] for r in compile_policy(BASE)["network_policies"].values()]
    assert {e["host"]: e.get("access") for e in eps}["registry.npmjs.org"] == "read-only"


def test_read_write_must_be_explicit():
    p = policy(network={"allow": [{"host": "uploads.example.com", "access": "read-write"}, "pypi.org"]}, github=None)
    eps = {r["endpoints"][0]["host"]: r["endpoints"][0] for r in compile_policy(p)["network_policies"].values()}
    assert eps["uploads.example.com"]["access"] == "read-write" and eps["pypi.org"]["access"] == "read-only"


@pytest.mark.parametrize("entry", [{"host": "x.com", "access": "full"}, {"host": "x.com", "path": "/"}, 42])
def test_rejects_bad_network_entries(entry):
    with pytest.raises(PolicyError):
        compile_policy(policy(network={"allow": [entry]}))


def test_github_restricted_to_org():
    p = policy(github={"org": "acme", "permissions": {"contents": "write"}})
    eps = {r["endpoints"][0]["host"]: r["endpoints"][0] for r in compile_policy(p)["network_policies"].values()}
    gh = eps["github.com"]
    assert "access" not in gh and gh["enforcement"] == "enforce"
    assert {(r["allow"]["method"], r["allow"]["path"]) for r in gh["rules"]} == {
        ("GET", "/acme/**"), ("POST", "/acme/*/git-upload-pack"), ("POST", "/acme/*/git-receive-pack")}
    assert all(r["allow"]["path"].startswith("/repos/acme/") for r in eps["api.github.com"]["rules"])


@pytest.mark.parametrize("org", ["", "acme/evil", "-acme", "a" * 40, "acme*"])
def test_rejects_bad_github_org(org):
    with pytest.raises(PolicyError):
        compile_policy(policy(github={"org": org}))


def test_platform_endpoints_only_for_agent_binaries():
    c = compile_policy(BASE, platform={"llm_gateway_host": "llm.company.internal", "policy_api_host": "policy.company.internal"})
    gw, api = c["network_policies"]["tether_llm_gateway"], c["network_policies"]["tether_policy_api"]
    assert gw["endpoints"][0]["host"] == "llm.company.internal" and gw["endpoints"][0]["access"] == "read-write"
    assert {r["allow"]["path"] for r in api["endpoints"][0]["rules"]} == {"/v1/**"}
    # Real paths only: npm's claude/codex are symlinks to JavaScript run by node; python is a symlink.
    assert [b["path"] for b in gw["binaries"]] == BASE.get("agent_binaries", ["/usr/local/bin/node"])
    assert all("tls" not in e and "allowed_ips" not in e for r in (gw, api) for e in r["endpoints"])
    assert "tether_llm_gateway" not in compile_policy(BASE)["network_policies"]


def test_model_provider_hosts_never_reachable_directly():
    hosts = {r["endpoints"][0]["host"] for r in compile_policy(BASE)["network_policies"].values()}
    assert not hosts & {"api.anthropic.com", "api.openai.com", "claude.ai", "chatgpt.com"}


GPU = {"local_inference_hosts": "gpu.company.internal, vllm.ml.internal"}


@pytest.mark.parametrize("host", ["gpu.company.internal", "node1.gpu.company.internal", "VLLM.ml.internal"])
def test_rejects_local_inference_hosts(host):
    with pytest.raises(PolicyError, match="local inference"):
        compile_policy(policy(network={"allow": [host]}), platform=GPU)


@pytest.mark.parametrize("host", ["host.openshell.internal", "HOST.docker.internal", "localhost", "x.localhost"])
def test_rejects_host_aliases(host):
    with pytest.raises(PolicyError, match="host aliases"):
        compile_policy(policy(network={"allow": [host]}, github=None))


@pytest.mark.parametrize("host", ["127.0.0.1", "192.168.1.27", "10.0.0.1"])
def test_rejects_address_literals(host):
    with pytest.raises(PolicyError, match="not addresses"):
        compile_policy(policy(network={"allow": [host]}, github=None))


def test_rejects_platform_hosts_in_allow():
    with pytest.raises(PolicyError, match="platform hosts"):
        compile_policy(policy(network={"allow": ["llm.company.internal"]}, github=None),
                       platform={"llm_gateway_host": "llm.company.internal", "policy_api_host": "policy.company.internal"})


def test_local_inference_hosts_list_form_and_unrelated_hosts_pass():
    compile_policy(policy(network={"allow": ["notgpu.company.internal", "pypi.org"]}, github=None),
                   platform={"local_inference_hosts": ["gpu.company.internal"]})


def test_local_model_grant():
    compile_policy(policy(llm={"local": {"models": ["company-coder-*"]}}))
    with pytest.raises(PolicyError):
        compile_policy(policy(llm={"local": {"models": []}}))


def test_guardrails_are_not_compiled_into_the_sandbox():
    g = {"input": {"secrets": True, "pii": True, "deny_patterns": ["(?i)drop table"]}, "output": {"secrets": True}, "on_error": "deny"}
    assert compile_policy(policy(guardrails=g)) == compile_policy(BASE)


@pytest.mark.parametrize("g", [
    {"on_error": "allow"},
    {"input": {"secrets": "yes"}},
    {"input": {"deny_patterns": ["("]}},
    {"input": {"deny_patterns": [""]}},
    {"input": {"deny_patterns": ["x"] * 101}},
    {"input": {"classifier": True}},
    {"inputs": {}},
    ["secrets"],
])
def test_rejects_bad_guardrails(g):
    with pytest.raises(PolicyError, match="guardrails"):
        compile_policy(policy(guardrails=g))
