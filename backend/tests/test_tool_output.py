"""tool_output: ANSI stripping, head+tail clipping with an explicit marker, spilling, binary detection."""

from __future__ import annotations

from app import tool_output as to


def test_strip_ansi_removes_csi_osc_and_overstrike():
    s = "\x1b[31mred\x1b[0m \x1b]0;title\x07ok \x1b[2K\x1b[1Gdone b\x08bold"
    assert to.strip_ansi(s) == "red ok done bold"
    assert to.strip_ansi("") == ""


def test_clip_untouched_when_within_limit():
    assert to.clip("abc", limit=10) == ("abc", 0)


def test_clip_keeps_head_and_tail_with_marker():
    lines = [f"line {i:04d}" for i in range(2000)]
    text = "\n".join(lines)
    shown, elided = to.clip(text, limit=1000, head_ratio=0.5)
    assert elided > 0
    assert shown.startswith("line 0000")
    assert shown.rstrip().endswith("line 1999")  # the TAIL survives (errors/flags live there)
    assert f"[… {elided} chars /" in shown and "lines elided …]" in shown
    assert len(shown) < 1200
    # nothing lost or duplicated: head + elided + tail == original length
    marker_line = next(l for l in shown.splitlines() if l.startswith("[…"))
    assert len(shown) - len(marker_line) - 1 + elided == len(text)


def test_clip_head_ratio_biases_toward_tail():
    text = "x" * 10_000
    shown, _ = to.clip(text, limit=1000, head_ratio=0.2)
    head = shown.split("[…")[0]
    assert len(head) <= 250


def test_is_binary():
    assert to.is_binary(b"\x00\x01\x02ELF")
    assert to.is_binary("abc\x00def")
    assert not to.is_binary("plain text\nwith lines\n")
    assert not to.is_binary("héllo wörld — ünïcode".encode("utf-8"))
    assert to.is_binary(bytes(range(1, 32)) * 50)
    assert not to.is_binary("")


def test_spill_writes_full_text(tmp_path):
    p = to.spill("hello\nworld", dir=tmp_path / "a" / "b", name="shell 001/../x.log")
    assert p.parent == tmp_path / "a" / "b"  # name is sanitized — no traversal
    assert p.read_text(encoding="utf-8") == "hello\nworld"


def test_render_for_model_spills_and_points_to_relative_path(tmp_path):
    spill_dir = tmp_path / "outputs" / "work" / "s1" / "tool-output"
    text = "\x1b[32mstart\x1b[0m\n" + "noise\n" * 5000 + "FLAG{tail_is_kept}\n"
    out = to.render_for_model(text, limit=500, spill_dir=spill_dir, name="shell-001.log", root=tmp_path)
    assert "\x1b" not in out
    assert "FLAG{tail_is_kept}" in out
    assert "Full output saved to outputs/work/s1/tool-output/shell-001.log" in out
    saved = (spill_dir / "shell-001.log").read_text(encoding="utf-8")
    assert saved.startswith("start\n") and "FLAG{tail_is_kept}" in saved


def test_render_for_model_small_output_no_spill(tmp_path):
    out = to.render_for_model("short", limit=500, spill_dir=tmp_path / "sp", name="x.log")
    assert out == "short"
    assert not (tmp_path / "sp").exists()


def test_render_for_model_binary(tmp_path):
    out = to.render_for_model("\x00\x01binary\x00", limit=500, spill_dir=tmp_path, name="x")
    assert out.startswith("[binary output:")
