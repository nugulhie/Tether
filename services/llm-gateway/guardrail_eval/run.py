"""Guardrail evaluation (ADR 0002, B3): how much the rule-based guardrails miss and how often they block clean text.

    cd services/llm-gateway && python -m guardrail_eval.run            # report (markdown) on stdout
    python -m guardrail_eval.run --json                                # the same numbers as JSON

cases.jsonl, one case per line:
    kind "detect"   must be caught. expect: a rule name (secrets.github_token) or a family (secrets, pii); a family
                    means the rules do not cover it yet, so a miss there is a coverage gap, reported as such.
    kind "evasion"  a known way around the rules; measured, not required.
    kind "clean"    must not be blocked (text that looks like a secret or personal data but is not).
Key-shaped values are generated here ({{name}} placeholders, a fixed seed per case), so the dataset holds no
strings that look like live credentials. Every case is checked twice: whole (as a request is) and as a response
streamed in small events (OutputScanner), where a match split across events must still be found.
"""
import base64
import json
import random
import string
import sys
from pathlib import Path

from gateway import guardrails as gr

CASES = Path(__file__).with_name("cases.jsonl")
RULES = {"secrets": True, "pii": True}
UP, ALNUM = string.ascii_uppercase + string.digits, string.ascii_letters + string.digits


def _card(rnd, prefix, length):
    body = prefix + "".join(rnd.choice(string.digits) for _ in range(length - len(prefix) - 1))
    for check in string.digits:
        if gr._luhn(body + check):
            return body + check


def _groups(s, sep):
    return sep.join(s[i:i + 4] for i in range(0, len(s), 4))


def generate(name, rnd):
    """The value for one {{placeholder}}."""
    name, _, arg = name.partition(":")
    pick = lambda chars, n: "".join(rnd.choice(chars) for _ in range(n))  # noqa: E731
    gh = "ghp_" + pick(ALNUM, 36)
    simple = {
        "aws": lambda: "AKIA" + pick(UP, 16), "aws_temp": lambda: "ASIA" + pick(UP, 16),
        "gh_classic": lambda: gh, "gh_oauth": lambda: "gho_" + pick(ALNUM, 36), "gh_server": lambda: "ghs_" + pick(ALNUM, 36),
        "gh_refresh": lambda: "ghr_" + pick(ALNUM, 40), "gh_fine": lambda: "github_pat_" + pick(ALNUM + "_", 82),
        "slack_bot": lambda: "xoxb-" + pick(string.digits, 12) + "-" + pick(string.digits, 13) + "-" + pick(ALNUM, 24),
        "slack_user": lambda: "xoxp-" + pick(string.digits, 12) + "-" + pick(ALNUM, 30),
        "anthropic": lambda: "sk-ant-api03-" + pick(ALNUM + "_-", 93),
        "openai_proj": lambda: "sk-proj-" + pick(ALNUM + "_-", 120), "openai_legacy": lambda: "sk-" + pick(ALNUM, 48),
        "session": lambda: "ast_" + pick(ALNUM + "_-", 43),
        "stripe": lambda: "sk_live_" + pick(ALNUM, 24), "stripe_restricted": lambda: "rk_live_" + pick(ALNUM, 24),
        "stripe_test": lambda: "sk_test_" + pick(ALNUM, 24), "google": lambda: "AIza" + pick(ALNUM + "_-", 35),
        "jwt": lambda: ".".join(base64.urlsafe_b64encode(p.encode()).decode().rstrip("=") for p in
                                ('{"alg":"HS256","typ":"JWT"}', '{"sub":"1234567890","name":"kim"}')) + "." + pick(ALNUM + "_-", 43),
        "sha40": lambda: pick("0123456789abcdef", 40), "sha64": lambda: pick("0123456789abcdef", 64),
        "uuid": lambda: "-".join(pick("0123456789abcdef", n) for n in (8, 4, 4, 4, 12)),
        "aws_spaced": lambda: _groups("AKIA" + pick(UP, 16), " "),
        "aws_lower": lambda: ("AKIA" + pick(UP, 16)).lower(),
        "gh_split": lambda: gh[:20] + "\n" + gh[20:], "gh_zwsp": lambda: gh[:10] + "​" + gh[10:],
        "gh_b64": lambda: base64.b64encode(gh.encode()).decode(),
        "anthropic_reversed": lambda: ("sk-ant-api03-" + pick(ALNUM, 93))[::-1],
    }
    if name in simple:
        return simple[name]()
    if name == "pk":
        return f"-----BEGIN {arg}PRIVATE KEY-----"
    if name.startswith(("b64_", "alnum_")):
        n = int(name.split("_")[1])
        return pick(ALNUM + "+/" if name.startswith("b64") else ALNUM, n)
    if name.startswith("card"):
        prefix, length = arg.split(":")
        c = _card(rnd, prefix, int(length))
        return {"card": c, "card_spaced": _groups(c, " "), "card_dashed": _groups(c, "-"), "card_dotted": _groups(c, ".")}[name]
    raise KeyError(f"unknown placeholder {{{{{name}}}}}")


def load_cases(path=CASES):
    cases = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        c = json.loads(line)
        rnd = random.Random(c["id"])
        text, out = c["text"], ""
        while "{{" in text:
            before, _, rest = text.partition("{{")
            name, _, text = rest.partition("}}")
            out += before + generate(name, rnd)
        c["text"] = out + text
        cases.append(c)
    return cases


def caught(hits, expect):
    return any(h == e or h.startswith(e + ".") for h in hits for e in expect)


def streamed(text):
    """Rules hit when `text` arrives as an OpenAI-style stream, a few characters per event."""
    sc = gr.OutputScanner({"output": RULES}, streaming=True)
    rnd = random.Random(text)
    i = 0
    try:
        while i < len(text):
            n = rnd.randint(1, 7)
            event = {"choices": [{"delta": {"content": text[i:i + n]}}]}
            sc.feed(b"data: " + json.dumps(event, ensure_ascii=False).encode() + b"\n\n")
            i += n
        sc.feed(b"data: [DONE]\n\n")
        sc.finish()
    except gr.Violation as v:
        return v.rules
    return []


def evaluate(cases=None):
    cases = cases if cases is not None else load_cases()
    rows = []
    for c in cases:
        whole, stream = gr.scan(c["text"], RULES), streamed(c["text"])
        if c["kind"] == "clean":
            rows.append({**c, "whole": whole, "stream": stream, "ok": not whole and not stream})
        else:
            rows.append({**c, "whole": whole, "stream": stream,
                         "ok": caught(whole, c["expect"]) and caught(stream, c["expect"]),
                         "gap": all("." not in e for e in c["expect"])})
    return rows


def summary(rows):
    def rate(sel):
        sel = list(sel)
        return {"cases": len(sel), "ok": sum(r["ok"] for r in sel)}
    covered = [r for r in rows if r["kind"] == "detect" and not r["gap"]]
    per_rule = {}
    for r in covered:
        per_rule.setdefault(r["expect"][0], []).append(r)
    return {
        "covered": rate(covered),
        "per_rule": {k: rate(v) for k, v in sorted(per_rule.items())},
        "coverage_gaps": rate(r for r in rows if r["kind"] == "detect" and r["gap"]),
        "evasion": rate(r for r in rows if r["kind"] == "evasion"),
        "clean": rate(r for r in rows if r["kind"] == "clean"),
        "missed": [r["id"] for r in covered if not r["ok"]],
        "gaps_missed": [f"{r['id']} ({r.get('note', '')})" for r in rows if r["kind"] == "detect" and r["gap"] and not r["ok"]],
        "evasion_missed": [f"{r['id']} ({r.get('note', '')})" for r in rows if r["kind"] == "evasion" and not r["ok"]],
        "false_positives": [f"{r['id']}: {', '.join(sorted(set(r['whole'] + r['stream'])))}" for r in rows if r["kind"] == "clean" and not r["ok"]],
    }


def pct(d):
    return f"{d['ok']}/{d['cases']}" + (f" ({100 * d['ok'] / d['cases']:.0f}%)" if d["cases"] else "")


def markdown(s):
    out = ["| 구분 | 결과 |", "|---|---|",
           f"| 규칙이 다루는 비밀·개인정보 탐지(요청 전체, 스트리밍 응답 둘 다) | {pct(s['covered'])} |",
           f"| 막으면 안 되는 글을 통과시킨 비율 | {pct(s['clean'])} |",
           f"| 규칙이 다루지 않는 종류(적용 범위 밖) | {pct(s['coverage_gaps'])} 탐지 |",
           f"| 알려진 회피 수법 | {pct(s['evasion'])} 탐지 |", "", "규칙별:", "", "| 규칙 | 탐지 |", "|---|---|"]
    out += [f"| `{k}` | {pct(v)} |" for k, v in s["per_rule"].items()]
    for title, key in (("놓친 것(규칙이 다루는 종류)", "missed"), ("잘못 막은 것", "false_positives"),
                       ("적용 범위 밖이라 놓친 것", "gaps_missed"), ("회피 수법 중 놓친 것", "evasion_missed")):
        out += ["", f"{title}: " + (", ".join(s[key]) if s[key] else "없음")]
    return "\n".join(out)


def main(argv):
    s = summary(evaluate())
    print(json.dumps(s, ensure_ascii=False, indent=2) if "--json" in argv else markdown(s))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
