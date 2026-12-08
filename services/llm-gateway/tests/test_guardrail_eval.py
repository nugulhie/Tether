"""The guardrail evaluation (guardrail_eval/) as a regression gate: what the rules cover stays caught, clean text
stays unblocked, and fewer known evasions get through than when the numbers were published (docs/guardrail-eval.md)."""
from gateway import guardrails as gr
from guardrail_eval import run


def test_every_covered_case_is_caught_whole_and_streamed():
    s = run.summary(run.evaluate())
    assert s["missed"] == [] and s["covered"]["ok"] == s["covered"]["cases"] >= 40


def test_clean_text_is_not_blocked_except_the_known_case():
    # ok-27 is an order number written exactly like a resident registration number: digits alone cannot tell.
    s = run.summary(run.evaluate())
    assert s["false_positives"] == ["ok-27: pii.kr_resident_number"]


def test_known_evasions_do_not_regress():
    assert run.summary(run.evaluate())["evasion"]["ok"] >= 8


def test_dataset_holds_no_key_shaped_strings():
    # Keys are generated from {{placeholders}}; the file itself must not look like it leaks any.
    assert gr.scan(run.CASES.read_text(encoding="utf-8"), {"secrets": True}) == []


def test_placeholders_are_deterministic():
    assert [c["text"] for c in run.load_cases()] == [c["text"] for c in run.load_cases()]
