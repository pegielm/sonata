"""Coverage gaps: tolerant file-index parsing, path matching, gap computation, and the GET route."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app import coverage as C
from app.knowledge import knowledge as K

MESSY = """```tsv
rank\tpath\twhy
5\t./src/Auth/Login.py\tpassword check + session issue
5\tsrc\\db\\query.py:120\traw SQL built with f-strings
4\t\tsrc/upload/handler.py\tfile writes from user input
| 3 | src/utils/fmt.py | formatting |
|---|---|---|
2   docs/conf.py   sphinx config
# a comment line
not a row at all
x\tsrc/x.py\tbad rank
9\tsrc/crypto/keys.py\tclamped to 5
1\tsrc/auth/login.py\tduplicate, lower rank ignored
```"""


def test_parse_messy_tsv():
    rows = C.parse_file_index(MESSY)
    by = {r["path"]: r for r in rows}
    assert set(by) == {"src/auth/login.py", "src/db/query.py", "src/upload/handler.py", "src/utils/fmt.py",
                       "docs/conf.py", "src/crypto/keys.py"}
    assert by["src/auth/login.py"]["rank"] == 5 and "password" in by["src/auth/login.py"]["why"]
    assert by["src/crypto/keys.py"]["rank"] == 5
    assert by["src/utils/fmt.py"]["rank"] == 3 and by["docs/conf.py"]["rank"] == 2
    assert rows[0]["rank"] == 5  # sorted rank desc
    assert C.parse_file_index("") == [] and C.parse_file_index("rank\tpath\twhy") == []


def test_normalize_and_match():
    assert C.normalize_path(".\\Src\\Auth\\Login.py:42") == "src/auth/login.py"
    assert C.normalize_path("`src/a.py#L10-L20`") == "src/a.py"
    p = "src/auth/login.py"
    assert C.matches(p, "auth/login.py")                     # suffix at a '/' boundary
    assert C.matches(p, "repo/src/auth/login.py")            # a longer (absolute) path
    assert not C.matches(p, "th/login.py")                   # not at a boundary
    assert not C.matches(p, "src/auth/login.pyc")
    assert C.matches(p, "login.py", unique_basename=True)
    assert not C.matches(p, "login.py", unique_basename=False)
    assert "src/auth/login.py" in C.path_tokens("see C:\\repo\\src\\auth\\login.py:42 and x") or \
        any(C.matches(p, t) for t in C.path_tokens("see C:\\repo\\src\\auth\\login.py:42 and x"))


def test_gap_computation():
    rows = [{"rank": 5, "path": "src/auth/login.py", "why": ""}, {"rank": 4, "path": "src/db/query.py", "why": ""},
            {"rank": 4, "path": "src/a/util.py", "why": ""}, {"rank": 4, "path": "src/b/util.py", "why": ""},
            {"rank": 2, "path": "docs/conf.py", "why": ""}]
    out = C.compute_from(rows, [("test_plan-auth", "Test auth/login.py for SQLi"),
                                ("finding-x", "src/db/query.py:120"),
                                ("evidence-y", "touched util.py only"),    # ambiguous basename → no credit
                                ("note-z", "docs/conf.py")])
    files = {f["path"]: f for f in out["files"]}
    assert files["src/auth/login.py"]["touched_by"] == ["test_plan-auth"]
    assert files["src/db/query.py"]["touched_by"] == ["finding-x"]
    assert files["src/a/util.py"]["touched_by"] == []
    assert out["total"] == 4 and out["covered"] == 2
    assert [g["path"] for g in out["gaps"]] == ["src/a/util.py", "src/b/util.py"]
    assert C.compute_from([], [])["has_index"] is False


def test_compute_reads_the_store(tmp_path):
    base = str(tmp_path)
    K.write_data(base, kind="file-index", title="File Index",
                 body="5\tsrc/auth/login.py\tauth\n4\tsrc/db/query.py\tsql\n1\tREADME.md\tdocs")
    K.write_data(base, kind="test_plan", title="TP-1 login", body="Review ./src/auth/login.py for bypass")
    K.write_data(base, kind="note", title="Coverage Map", body="src/db/query.py deferred")  # notes don't count
    out = C.compute(base)
    assert out["has_index"] and out["index_id"] == "file-index-file-index"
    assert (out["covered"], out["total"]) == (1, 2) and out["gaps"][0]["path"] == "src/db/query.py"
    K.write_finding(base, {"title": "SQLi", "severity": "high", "location": "src/db/query.py:12"})
    assert C.compute(base)["covered"] == 2


def test_coverage_route(tmp_path):
    from app.main import app

    with TestClient(app) as c:
        assert c.get("/api/pentests/nope/coverage").status_code == 404
        pid = c.post("/api/pentests", json={"name": "cov-pytest", "working_dir": str(tmp_path)}).json()["id"]
        try:
            c.post(f"/api/pentests/{pid}/data", json={"kind": "file-index", "title": "File Index",
                                                      "body": "5\tapp/views.py\tinput"})
            r = c.get(f"/api/pentests/{pid}/coverage").json()
            assert r["total"] == 1 and r["covered"] == 0 and r["gaps"][0]["path"] == "app/views.py"
        finally:
            c.delete(f"/api/pentests/{pid}")
