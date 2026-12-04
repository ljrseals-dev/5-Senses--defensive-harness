"""Tests for the Recipe 5.1 audit-log fixes (EXPERIMENTAL). The log class needs only the standard library, but the
recipe module imports `ssl`/`subprocess` at top level, so import it normally and use AuditLog directly."""
import json, os, stat, sys
import pytest

import recipe_5_1_secure_diagnostic_agent as r5

AL = r5.AuditLog


def _write(a, n, tag="x"):
    for i in range(n):
        a.write({"event": "served", "cn": "c", "cmd": f"{tag}{i}"})


def test_chain_verifies(tmp_path):
    p = str(tmp_path / "a.jsonl"); _write(AL(p), 5); assert AL.verify(p)


def test_restart_resumes_the_chain(tmp_path):
    """The reproduced defect: a new AuditLog on a non-empty file restarted from the zero hash and broke verify()."""
    p = str(tmp_path / "a.jsonl"); _write(AL(p), 3); _write(AL(p), 3, "y")
    assert AL.verify(p)
    recs = [json.loads(l) for l in open(p)]
    assert recs[3]["prev"] == recs[2]["hash"]


def test_many_restarts(tmp_path):
    p = str(tmp_path / "a.jsonl")
    for k in range(6):
        _write(AL(p), 2, f"r{k}")
    assert AL.verify(p) and len(open(p).read().splitlines()) == 12


@pytest.mark.parametrize("mutation", ["edit", "delete", "reorder"])
def test_tampering_is_detected(tmp_path, mutation):
    p = str(tmp_path / "a.jsonl"); _write(AL(p), 5); L = open(p).read().splitlines()
    if mutation == "edit":
        r = json.loads(L[2]); r["cn"] = "evil"; L[2] = json.dumps(r, sort_keys=True)
    elif mutation == "delete":
        del L[2]
    else:
        L[1], L[2] = L[2], L[1]
    open(p, "w").write("\n".join(L) + "\n")
    assert not AL.verify(p)


def test_torn_last_line_is_reported_not_raised(tmp_path):
    p = str(tmp_path / "a.jsonl"); _write(AL(p), 3); open(p, "a").write('{"broken":')
    assert AL.verify(p) is False


def test_restart_after_torn_line_starts_a_marked_segment_on_its_own_line(tmp_path):
    p = str(tmp_path / "a.jsonl"); _write(AL(p), 3); open(p, "a").write('{"broken":'); _write(AL(p), 2)
    lines = open(p).read().splitlines(); parsed, bad = [], 0
    for l in lines:
        try: parsed.append(json.loads(l))
        except ValueError: bad += 1
    assert bad == 1 and parsed[3]["prev"].startswith("torn:") and len(parsed) == 5


def test_size_cap_and_file_count_hold(tmp_path):
    p = str(tmp_path / "a.jsonl"); _write(AL(p, max_bytes=2000, keep_files=1), 60)
    assert {x.name for x in tmp_path.iterdir()} <= {"a.jsonl", "a.jsonl.1"}
    assert os.path.getsize(p) <= 2000 + 700


def test_rotation_links_new_file_to_old_final_hash_and_each_verifies(tmp_path):
    p = str(tmp_path / "a.jsonl"); _write(AL(p, max_bytes=2000, keep_files=1), 60)
    first = json.loads(open(p).readline()); old = [json.loads(l) for l in open(p + ".1")]
    assert first["rolled_from"] == first["prev"] == old[-1]["hash"]
    assert AL.verify(p) and AL.verify(p + ".1")


def test_keep_files_zero_discards_old_file(tmp_path):
    p = str(tmp_path / "a.jsonl"); _write(AL(p, max_bytes=1500, keep_files=0), 60)
    assert [x.name for x in tmp_path.iterdir()] == ["a.jsonl"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_log_is_owner_only(tmp_path):                     # NOT verified in the authoring sandbox (os.open blocked there)
    p = str(tmp_path / "a.jsonl"); _write(AL(p), 1)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_token_bucket_caps_a_burst():
    b = r5.TokenBucket(5, 0.2)
    assert sum(b.allow() for _ in range(50)) == 5


def test_repos_own_selftest_still_passes():                # needs `cryptography`, loopback sockets and TLS 1.3
    pytest.importorskip("cryptography")
    r5.selftest()
