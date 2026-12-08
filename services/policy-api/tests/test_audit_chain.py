"""Audit hash chain: modifying, deleting or reordering an event is detectable."""
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, update

import app.main as m
from app import audit_chain
from app.auth import Principal
from app.models import AuditEvent

client = TestClient(m.app)
ADMIN = {"Authorization": "Bearer dev:secops:tether-admins"}
ACTOR = Principal(kind="service", user_id="test")


def write(n):
    with m.Session() as db:
        for i in range(n):
            m.record(db, "policy.publish", ACTOR, source="test", data={"i": i})
        db.commit()


def ids():
    with m.Session() as db:
        return list(db.scalars(select(AuditEvent.id).where(AuditEvent.hash.is_not(None)).order_by(AuditEvent.id)))


def verify():
    with m.Session() as db:
        return audit_chain.verify(db)


def test_events_are_chained_and_verify():
    write(5)
    r = verify()
    assert r["ok"] and r["events"] >= 5 and r["head_id"] == ids()[-1]
    with m.Session() as db:
        first, second = db.scalars(select(AuditEvent).where(AuditEvent.hash.is_not(None)).order_by(AuditEvent.id).limit(2))
        assert first.prev_hash == audit_chain.GENESIS and second.prev_hash == first.hash


def test_modified_event_is_detected():
    write(5)
    target = ids()[2]
    with m.Session() as db:
        e = db.get(AuditEvent, target)
        e.payload = {**e.payload, "message": "nothing happened"}
        db.commit()
    r = verify()
    assert not r["ok"] and r["broken_at"] == target and "modified" in r["reason"]


def test_deleted_event_is_detected():
    write(5)
    victim = ids()[2]
    with m.Session() as db:
        db.execute(delete(AuditEvent).where(AuditEvent.id == victim))
        db.commit()
    r = verify()
    assert not r["ok"] and r["broken_at"] == ids()[2] and "deleted" in r["reason"]


def test_unhashed_event_inside_the_chain_is_detected():
    write(3)
    with m.Session() as db:
        db.execute(update(AuditEvent).where(AuditEvent.id == ids()[1]).values(hash=None))
        db.commit()
    assert not verify()["ok"]


def test_several_events_in_one_transaction_link_in_order():
    with m.Session() as db:
        a = audit_chain.append(db, "policy.publish", {"n": 1})
        b = audit_chain.append(db, "policy.publish", {"n": 2})
        assert b.prev_hash == a.hash
        db.commit()
    assert verify()["ok"]


def test_chain_endpoint_is_admin_only():
    write(1)
    r = client.get("/v1/admin/audit/chain", headers=ADMIN)
    assert r.status_code == 200 and r.json()["ok"] is True
    assert client.get("/v1/admin/audit/chain", headers={"Authorization": "Bearer dev:kim"}).status_code == 403
    assert client.get("/v1/admin/audit/chain", headers={"Authorization": "Bearer siem-secret"}).status_code == 200


# --- off-server check: the export, read by infra/installer/tether-audit-verify (which does not import app.*) ---
import importlib.machinery
import importlib.util
import io
import json
from pathlib import Path

_VERIFY = Path(__file__).resolve().parents[3] / "infra" / "installer" / "tether-audit-verify"
_loader = importlib.machinery.SourceFileLoader("tether_audit_verify", str(_VERIFY))
_spec = importlib.util.spec_from_loader("tether_audit_verify", _loader)
tav = importlib.util.module_from_spec(_spec)
_loader.exec_module(tav)


def exported():
    out = io.StringIO()
    with m.Session() as db:
        audit_chain.export(db, out)
    return out.getvalue().splitlines(keepends=True)


def head():
    r = verify()
    return (r["head_id"], r["head_hash"], "test")


def check(lines, anchors=()):
    return tav.verify(iter(lines), list(anchors))


def test_export_verifies_off_server_with_an_anchor():
    write(4)
    anchor = head()
    with m.Session() as db:
        m.record(db, "policy.publish", ACTOR, source="test", data={"text": "한글 ünïcode"})
        db.commit()
    write(2)
    lines = exported()
    assert json.loads(lines[0])["format"] == tav.FORMAT == audit_chain.FORMAT
    r = check(lines, [anchor])
    assert r["ok"] and r["events"] == len(lines) - 1 and r["anchors"][0]["ok"]
    assert r["head_hash"] == verify()["head_hash"]


def test_verifier_hashes_like_the_server():
    payload = {"b": [1, 2.5, None, True], "a": {"z": "한글", "y": "ü"}, "n": 10**20}
    assert tav.event_hash(audit_chain.GENESIS, "x.y", payload) == audit_chain.event_hash(audit_chain.GENESIS, "x.y", payload)


def test_verifier_finds_a_changed_event():
    write(4)
    target = ids()[1]
    with m.Session() as db:
        e = db.get(AuditEvent, target)
        e.payload = {**e.payload, "message": "nothing happened"}
        db.commit()
    r = check(exported())
    assert not r["ok"] and r["broken"]["at"] == target and "changed" in r["broken"]["reason"]


def test_verifier_finds_a_deleted_event():
    write(4)
    victim = ids()[1]
    with m.Session() as db:
        db.execute(delete(AuditEvent).where(AuditEvent.id == victim))
        db.commit()
    r = check(exported())
    assert not r["ok"] and "deleted" in r["broken"]["reason"]


def test_an_anchor_finds_events_cut_off_the_end():
    write(4)
    anchor = head()
    with m.Session() as db:
        db.execute(delete(AuditEvent).where(AuditEvent.id == anchor[0]))
        db.commit()
    lines = exported()
    assert check(lines)["ok"]                      # the chain alone cannot tell
    r = check(lines, [anchor])
    assert not r["ok"] and "cut off the end" in r["anchors"][0]["reason"]


def test_an_anchor_finds_a_log_rewritten_with_fresh_hashes():
    write(4)
    anchor = head()
    # Someone with database access changes an event and recomputes every hash after it.
    with m.Session() as db:
        prev = audit_chain.GENESIS
        for e in db.scalars(select(AuditEvent).where(AuditEvent.hash.is_not(None)).order_by(AuditEvent.id)):
            if e.id == ids()[1]:
                e.payload = {**e.payload, "message": "nothing happened"}
            e.prev_hash, e.hash = prev, audit_chain.event_hash(prev, e.event_type, e.payload)
            prev = e.hash
        db.commit()
    lines = exported()
    assert check(lines)["ok"]                      # consistent again
    r = check(lines, [anchor])
    assert not r["ok"] and "rewritten" in r["anchors"][0]["reason"]


def test_verifier_cli(tmp_path, capsys):
    write(3)
    f = tmp_path / "audit.jsonl"
    f.write_text("".join(exported()), encoding="utf-8")
    hid, hhash, _ = head()
    backup = tmp_path / "20261208T000000Z-0.1.0" / "backup.json"
    backup.parent.mkdir()
    backup.write_text(json.dumps({"audit": {"head_id": hid, "head_hash": hhash, "events": 3}}))
    assert tav.main([str(f), "--backup", str(backup.parent)]) == 0
    assert "passed" in capsys.readouterr().out
    assert tav.main([str(f), "--anchor", f"{hid}:{'0' * 64}"]) == 1
    assert tav.main([str(tmp_path / "missing.jsonl")]) == 2


def test_backups_folder_leaves_out_backups_a_restore_replaced(tmp_path):
    write(3)
    hid, hhash, _ = head()

    def backup(name, created, head_id, head_hash):
        d = tmp_path / name
        d.mkdir()
        (d / "backup.json").write_text(json.dumps({"created": created, "audit": {"head_id": head_id, "head_hash": head_hash}}))

    backup("a-restored", "2026-12-01T00:00:00Z", hid, hhash)            # the backup that was restored: must match
    backup("b-replaced", "2026-12-02T00:00:00Z", hid + 50, "f" * 64)    # taken on the history the restore replaced
    backup("c-pre-restore", "2026-12-03T09:59:59Z", 2, "e" * 64)        # safety backup just before the restore
    (tmp_path / ".restores").write_text(json.dumps(
        {"restored_at": "2026-12-03T10:00:00Z", "backup": "a-restored", "backup_created": "2026-12-01T00:00:00Z"}) + "\n")
    anchors, skipped = tav.anchors_from_backups(str(tmp_path))
    assert [a[2] for a in anchors] == ["a-restored"] and len(skipped) == 2
    assert check(exported(), anchors)["ok"]
    # A backup taken after the restore is an anchor again, and a wrong one fails.
    backup("d-after", "2026-12-04T00:00:00Z", hid, "0" * 64)
    anchors, _ = tav.anchors_from_backups(str(tmp_path))
    assert not check(exported(), anchors)["ok"]


# --- anchors kept by the SIEM (ADR 0002, B5) ---

def siem_file(tmp_path, lines):
    f = tmp_path / "siem.jsonl"
    f.write_text("".join(lines), encoding="utf-8")
    return str(f)


def pulled(after_id=0):
    from fastapi.testclient import TestClient
    r = TestClient(m.app).get("/v1/audit/events", headers={"Authorization": "Bearer siem-secret"}, params={"after_id": after_id})
    return r.json()


def test_events_pulled_by_the_siem_are_anchors(tmp_path):
    write(4)
    page = pulled()
    # Pulled events one per line, and the same as a page per line (as some collectors keep them).
    f = siem_file(tmp_path, [json.dumps(e) + "\n" for e in page["events"]] + [json.dumps(page) + "\n", "not json\n"])
    anchors, notes = tav.anchors_from_siem(f, [], None)
    assert len(anchors) == len(page["events"]) and any("not JSON" in n for n in notes)
    assert check(exported(), anchors)["ok"]
    # Rewritten with fresh hashes: every event the SIEM holds disagrees.
    with m.Session() as db:
        prev = audit_chain.GENESIS
        for e in db.scalars(select(AuditEvent).where(AuditEvent.hash.is_not(None)).order_by(AuditEvent.id)):
            e.payload = {**e.payload, "message": "rewritten"}
            e.prev_hash, e.hash = prev, audit_chain.event_hash(prev, e.event_type, e.payload)
            prev = e.hash
        db.commit()
    r = check(exported(), anchors)
    assert check(exported())["ok"] and not r["ok"] and all("rewritten" in a["reason"] for a in r["anchors"])


def test_anchor_lines_from_the_policy_api_log(tmp_path, capsys):
    write(3)
    a = m.anchor_once()
    docker = json.dumps({"log": json.dumps({"time": 1, "tether_audit_anchor": a}) + "\n", "stream": "stderr"})
    f = siem_file(tmp_path, [docker + "\n"])
    with m.Session() as db:
        db.execute(delete(AuditEvent).where(AuditEvent.id == a["head_id"]))
        db.commit()
    export = tmp_path / "audit.jsonl"
    export.write_text("".join(exported()), encoding="utf-8")
    assert tav.main([str(export), "--siem", f]) == 1
    assert "cut off the end" in capsys.readouterr().out


def test_siem_anchors_after_the_export_or_on_replaced_history_are_left_out(tmp_path, capsys):
    write(3)
    lines = exported()
    exported_at = tav._ts(json.loads(lines[0])["exported_at"])
    ms = int(exported_at.replace(tzinfo=tav.datetime.timezone.utc).timestamp() * 1000)
    late = {"time": ms + 60_000, "tether_audit_anchor": {"ok": True, "head_id": 999, "head_hash": "a" * 64}}
    replaced = {"time": ms - 3_600_000, "id": 998, "tether_chain": {"hash": "b" * 64}}
    good = pulled()["events"]
    f = siem_file(tmp_path, [json.dumps(x) + "\n" for x in [late, replaced, *good]])
    export = tmp_path / "audit.jsonl"
    export.write_text("".join(lines), encoding="utf-8")
    assert tav.main([str(export), "--siem", f]) == 1                # 998 is not in the export
    capsys.readouterr()
    restores = tmp_path / ".restores"
    t = lambda d: (exported_at + tav.datetime.timedelta(hours=d)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    restores.write_text(json.dumps({"restored_at": t(-0.5), "backup": "x", "backup_created": t(-2)}) + "\n")
    assert tav.main([str(export), "--siem", f, "--restores", str(restores)]) == 0
    out = capsys.readouterr().out
    assert "written after the export" in out and "a restore replaced" in out and "passed" in out
    assert tav.main([str(export), "--siem", f, "--restores", str(restores), "--until", t(1)]) == 1   # 999 now expected
