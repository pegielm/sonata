"""Regenerate the README screenshots from a seeded, fictional demo engagement.

    python scripts/screenshots.py                      # every shot, light + dark -> assets/screenshots/
    python scripts/screenshots.py --only overview,loot --themes dark
    python scripts/screenshots.py --build              # rebuild frontend/dist first
    python scripts/screenshots.py --keep               # leave the demo server running for inspection
    python scripts/screenshots.py --only hero-agent-map,hero-data-graph   # the two README hero images

What it does, in order:
  1. builds the UI (`npm run build` in frontend/) when frontend/dist is missing or --build is given;
  2. creates a fresh temp data dir and seeds it with scripts/demo_seed.py (SONATA_DATA_DIR / PENTEST_DB point
     only at that dir — the real data dir is never read or written);
  3. starts the real backend (`python -m app.cli serve`) on a free 127.0.0.1 port, serving the built UI;
  4. drives headless Chromium with Playwright (fixed clock, animations off, network limited to 127.0.0.1) and
     writes `<name>-<theme>.png` for every shot;
  5. stops the backend and deletes the temp dir (unless --keep).

The browser sees a few read-only overlays so the screenshots look like a run in progress without starting
any model: `/api/sessions/live` lists the demo's running/idle agents, the orchestrator snapshot names its
session, the usage card gets a burn rate, and `/api/runtimes` is answered from a fixed list (the real route
asks the installed agent CLIs for their models). No agent is launched; the script checks that the backend
reports no live session at the end.

Requirements: Python 3.11+, the backend installed (or run with the repo's backend venv), Playwright —
`pip install -e "backend[browser]"` then `python -m playwright install chromium`. Pillow is optional: with it
the PNGs are downscaled and palette-quantised with Pillow, without it the same is done inside Chromium.
Use --chromium <path to chrome.exe / chrome-headless-shell> to point at an existing browser build.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import secrets
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
FRONTEND = REPO / "frontend"
SEED = Path(__file__).resolve().parent / "demo_seed.py"

NO_ANIM_CSS = """
*, *::before, *::after { animation: none !important; transition: none !important; caret-color: transparent !important; }
* { cursor: none !important; scrollbar-width: none !important; }
*::-webkit-scrollbar { display: none !important; }
"""

# Fixed runtime list for the UI (the real /api/runtimes queries the installed agent CLIs).
RUNTIMES = [
    {"key": "claude", "label": "Claude Code", "models": ["claude-opus-4-5", "claude-sonnet-4-5", "claude-haiku-4-5"],
     "default": "", "note": "runs on your Claude plan (claude-agent-sdk)",
     "capabilities": {"resume": True, "model_switch": "live", "usage": True, "compact": False, "mcp": True}},
    {"key": "openai:9b1e4c7a0d22", "label": "LiteLLM gateway",
     "models": ["claude-opus-4-5", "claude-sonnet-4-5", "claude-haiku-4-5"], "default": "claude-opus-4-5",
     "runtime": "openai", "provider_id": "9b1e4c7a0d22",
     "note": "OpenAI-compatible · openai-compatible (http://127.0.0.1:4000/v1)",
     "capabilities": {"resume": True, "model_switch": "next_turn", "usage": True, "compact": True, "mcp": False}},
    {"key": "openai:3e8f5a1b6c90", "label": "Local Ollama", "models": ["qwen2.5-coder:32b", "llama3.1:70b"],
     "default": "qwen2.5-coder:32b", "runtime": "openai", "provider_id": "3e8f5a1b6c90",
     "note": "OpenAI-compatible · ollama (http://127.0.0.1:11434/v1)",
     "capabilities": {"resume": True, "model_switch": "next_turn", "usage": True, "compact": True, "mcp": False}},
]

# Environment variables never passed to the backend (credentials, auth, telemetry exporters).
_SECRET_HINTS = ("API_KEY", "TOKEN", "SECRET", "PASSWORD", "OTEL_", "ANTHROPIC", "OPENAI", "GITHUB_", "COPILOT",
                 "CURSOR", "CODEX", "DEEPSEEK", "GEMINI", "SONATA_", "PENTEST_")


# ----------------------------------------------------------------------------------------------------------
# Shots
# ----------------------------------------------------------------------------------------------------------
def _click_text(page, selector, text, timeout=4000):
    page.locator(selector, has_text=text).first.click(timeout=timeout)


def prep_overview(page, meta):
    page.wait_for_selector(".ov-kpis", timeout=15000)
    page.wait_for_selector(".us-roles", timeout=15000)


def prep_map(page, meta):
    page.wait_for_selector(".react-flow__node", timeout=15000)
    page.wait_for_timeout(600)
    with contextlib.suppress(Exception):  # fit the tree, then a little further out so every column shows
        page.locator(".react-flow__controls-fitview").first.click(timeout=2000)
        for _ in range(2):
            page.locator(".react-flow__controls-zoomout").first.click(timeout=2000)
        page.wait_for_timeout(500)
    # the root is the orchestrator hub: its popover opens without dimming the rest of the tree
    node = page.locator(".react-flow__node[data-id='root']")
    if not node.count():
        node = page.locator(f".react-flow__node[data-id='{meta['map_node']}']")
    node.first.click()
    page.wait_for_timeout(500)


def prep_workspace(page, meta):
    item = page.get_by_text("validator: SSRF via image proxy", exact=True).first
    item.wait_for(timeout=15000)
    item.scroll_into_view_if_needed()
    item.click()
    page.wait_for_timeout(800)


def prep_vulns(page, meta):
    page.wait_for_selector("text=SQL injection in product search", timeout=15000)
    page.locator("text=SQL injection in product search").first.click()
    page.wait_for_timeout(400)


def prep_loot(page, meta):
    page.wait_for_selector("text=JWT HS256 signing secret", timeout=15000)
    page.locator("text=JWT HS256 signing secret").first.click()
    page.wait_for_timeout(400)


def prep_data(page, meta):
    page.wait_for_selector("text=Acme Storefront — system overview", timeout=15000)


def prep_orchestrator(page, meta):
    page.wait_for_selector(".orc-cards", timeout=15000)


def prep_setup(page, meta):
    page.wait_for_selector("text=partners.acme.test", timeout=15000)
    page.wait_for_timeout(1200)


def prep_report(page, meta):
    page.wait_for_selector(".report-section", timeout=15000)


def prep_settings(page, meta):
    page.wait_for_selector(".ov-kpis", timeout=15000)
    page.get_by_role("button", name="Settings").first.click()
    page.wait_for_timeout(500)
    with contextlib.suppress(Exception):
        page.get_by_role("tab", name="Connections").first.click(timeout=2000)
    page.wait_for_timeout(400)


HERO = {"width": 1600, "height": 900, "storage": {"sidebarCollapsed": "1"}}


def _fit_canvas(page, zoom_outs: int = 0) -> None:
    """React Flow's own fit-view control, then `zoom_outs` clicks of its zoom-out control."""
    page.locator(".react-flow__controls-fitview").first.click(timeout=4000)
    page.wait_for_timeout(300)
    for _ in range(zoom_outs):
        page.locator(".react-flow__controls-zoomout").first.click(timeout=2000)
    page.wait_for_timeout(500)


_BBOX_JS = """(sel) => {
  const wrap = document.querySelector(sel);
  const pane = wrap.querySelector('.react-flow').getBoundingClientRect();
  let x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
  for (const n of wrap.querySelectorAll('.react-flow__node')) {
    const r = n.getBoundingClientRect();
    x0 = Math.min(x0, r.left); y0 = Math.min(y0, r.top); x1 = Math.max(x1, r.right); y1 = Math.max(y1, r.bottom);
  }
  return {pane: [pane.left, pane.top, pane.right, pane.bottom], box: [x0, y0, x1, y1]};
}"""


def _frame_whole_canvas(page, wrap: str, top_inset: int, bottom_inset: int, side_pad: int = 24) -> None:
    """Zoom out with the canvas's own control until every node fits inside the free area of the pane (below
    the overlaid toolbar / legend, above the caption), then pan by dragging empty canvas to centre it."""
    def bbox():
        return page.evaluate(_BBOX_JS, wrap)

    def fits() -> bool:
        b = bbox()
        (px0, py0, px1, py1), (x0, y0, x1, y1) = b["pane"], b["box"]
        return (x1 - x0) <= (px1 - px0) - 2 * side_pad and (y1 - y0) <= (py1 - py0) - top_inset - bottom_inset

    for _ in range(12):
        if fits():
            break
        page.locator(f"{wrap} .react-flow__controls-zoomout").first.click(timeout=2000)
        page.wait_for_timeout(250)
    # the zoom-out control moves in big steps: wheel back in a little at a time while everything still fits
    b = bbox()
    cx, cy = (b["box"][0] + b["box"][2]) / 2, (b["box"][1] + b["box"][3]) / 2
    page.mouse.move(cx, cy)
    for _ in range(30):
        page.mouse.wheel(0, -12)
        page.wait_for_timeout(80)
        if not fits():
            page.mouse.wheel(0, 12)
            page.wait_for_timeout(150)
            break
    b = bbox()
    (px0, py0, px1, py1), (x0, y0, x1, y1) = b["pane"], b["box"]
    dx = ((px0 + px1) / 2) - ((x0 + x1) / 2)
    dy = ((py0 + top_inset + py1 - bottom_inset) / 2) - ((y0 + y1) / 2)
    # grab an empty spot of the canvas (never a node) and drag by (dx, dy)
    start = page.evaluate("""([sel, x0, y0, x1, y1]) => {
      for (let y = y0 + 30; y < y1 - 30; y += 17) for (let x = x0 + 30; x < x1 - 30; x += 23) {
        const el = document.elementFromPoint(x, y);
        if (el && el.closest(sel) && el.classList.contains('react-flow__pane')) return [x, y];
      }
      return null;
    }""", [wrap, px0, py0 + top_inset, px1, py1 - bottom_inset])
    if start and (abs(dx) > 2 or abs(dy) > 2):
        page.mouse.move(start[0], start[1])
        page.mouse.down()
        page.mouse.move(start[0] + dx / 2, start[1] + dy / 2, steps=5)
        page.mouse.move(start[0] + dx, start[1] + dy, steps=5)
        page.mouse.up()
    page.wait_for_timeout(500)


def prep_hero_map(page, meta):
    page.wait_for_selector(".react-flow__node", timeout=15000)
    page.wait_for_timeout(800)
    _fit_canvas(page)
    _frame_whole_canvas(page, ".map-wrap", top_inset=78, bottom_inset=40)


def prep_hero_graph(page, meta):
    page.wait_for_selector("text=Acme Storefront — system overview", timeout=15000)
    page.get_by_role("button", name="Graph").first.click()
    page.wait_for_selector(".graph-wrap .react-flow__node", timeout=15000)
    page.wait_for_timeout(1200)
    # the view's own "Show agents" toggle: without the agent hubs the graph is the rows and their links
    page.get_by_label("Show agents").uncheck()
    page.wait_for_timeout(800)
    # the view's own Gravity slider: lower = a looser layout with room for the labels
    page.evaluate("""(v) => {
      const el = document.querySelector('.graph-gravity input[type=range]');
      const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      set.call(el, String(v));
      el.dispatchEvent(new Event('input', { bubbles: true }));
    }""", meta.get("hero_graph_gravity", 1.0))
    page.wait_for_timeout(1200)
    _fit_canvas(page)
    _frame_whole_canvas(page, ".graph-wrap", top_inset=60, bottom_inset=56)


# name -> (pentest key in meta, activeView, prepare, viewport height multiplier of --height[, overrides])
SHOTS = {
    "overview": ("pentest_id", "dashboard", prep_overview, 1.68),
    "agent-map": ("pentest_id", "tree", prep_map, 1.0),
    "workspace": ("pentest_id", "agents", prep_workspace, 1.0),
    "vulnerabilities": ("pentest_id", "vulns", prep_vulns, 1.6),
    "loot": ("pentest_id", "loot", prep_loot, 1.0),
    "pentest-data": ("pentest_id", "data", prep_data, 1.0),
    "orchestrator": ("pentest_id", "orchestrator", prep_orchestrator, 1.75),
    "setup": ("draft_id", "dashboard", prep_setup, 1.0),
    "report": ("pentest_id", "report", prep_report, 1.0),
    "settings": ("pentest_id", "dashboard", prep_settings, 1.0),
    # README heroes: wide viewport, navigation collapsed so the canvas gets the full width
    "hero-agent-map": ("pentest_id", "tree", prep_hero_map, 1.0, {**HERO, "height": 1000}),
    "hero-data-graph": ("pentest_id", "data", prep_hero_graph, 1.0, {**HERO, "clip_to": ".graph-wrap"}),
}


# ----------------------------------------------------------------------------------------------------------
# Backend + seed
# ----------------------------------------------------------------------------------------------------------
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _child_env(data_dir: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if not any(h in k.upper() for h in _SECRET_HINTS)}
    env.update({
        "SONATA_DATA_DIR": str(data_dir), "PENTEST_DB": str(data_dir / "app.db"),
        "SONATA_SECRET_BACKEND": "keyfile",  # never touch the OS keyring
        "PYTHONPATH": str(BACKEND), "PYTHONIOENCODING": "utf-8",
        "ACME_DEMO_GATEWAY_KEY": "demo-placeholder",  # the demo connection's env: reference (never used)
        # Belt and braces: should anything in the backend start a model client anyway, its outbound traffic
        # goes to a closed local port instead of the internet.
        "HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9",
        "https_proxy": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9",
        "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
    })
    return env


# The API always needs a credential: the demo server gets a fixed throwaway token via SONATA_TOKEN.
_DEMO_TOKEN = secrets.token_urlsafe(32)


def _get(url: str, timeout: float = 2.0) -> bytes:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {_DEMO_TOKEN}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — 127.0.0.1 only
        return r.read()


def _wait_health(base: str, proc, timeout: float = 60) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            raise RuntimeError("the backend exited during startup (see the server log)")
        with contextlib.suppress(Exception):
            if json.loads(_get(f"{base}/api/health")).get("ok"):
                return
        time.sleep(0.3)
    raise RuntimeError("the backend did not answer /api/health in time")


def _assert_nothing_live(base: str, after: str) -> None:
    """The demo must never run an agent. The browser sees a mocked live list, so ask the backend directly; if
    a session is live, stop it and abort the run."""
    live = json.loads(_get(f"{base}/api/sessions/live"))
    if not live:
        return
    ids = [s.get("session_id") for s in live]
    with contextlib.suppress(Exception):
        req = urllib.request.Request(f"{base}/api/stop-all", data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {_DEMO_TOKEN}"})
        urllib.request.urlopen(req, timeout=10).read()  # noqa: S310 — 127.0.0.1 only
    raise RuntimeError(f"an agent session went live after {after} ({', '.join(map(str, ids))}); stopped it "
                       "and aborted — the demo must never launch agents")


def build_frontend() -> None:
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    if not npm:
        sys.exit("npm is required to build the UI (frontend/dist is missing).")
    if not (FRONTEND / "node_modules").is_dir():
        sys.exit("frontend/node_modules is missing - run `npm install` in frontend/ first.")
    print("[shots] building the UI (npm run build)…", flush=True)
    subprocess.run([npm, "run", "build"], cwd=FRONTEND, check=True)


# ----------------------------------------------------------------------------------------------------------
# PNG optimisation
# ----------------------------------------------------------------------------------------------------------
_BROWSER_OPTIMIZE_JS = r"""
async ({b64, scale}) => {
  const img = new Image();
  img.src = 'data:image/png;base64,' + b64;
  await img.decode();
  const w = Math.round(img.width * scale), h = Math.round(img.height * scale);
  const cv = new OffscreenCanvas(w, h);
  const g = cv.getContext('2d');
  g.imageSmoothingEnabled = true; g.imageSmoothingQuality = 'high';
  g.drawImage(img, 0, 0, w, h);
  const d = g.getImageData(0, 0, w, h).data;
  // histogram over RGB555 bins (with exact sums for the palette colours)
  const N = 32768, cnt = new Uint32Array(N), sr = new Float64Array(N), sg = new Float64Array(N), sb = new Float64Array(N);
  const key = new Uint16Array(w * h);
  for (let i = 0, p = 0; i < d.length; i += 4, p++) {
    const k = ((d[i] >> 3) << 10) | ((d[i + 1] >> 3) << 5) | (d[i + 2] >> 3);
    key[p] = k; cnt[k]++; sr[k] += d[i]; sg[k] += d[i + 1]; sb[k] += d[i + 2];
  }
  let boxes = [[]];
  for (let k = 0; k < N; k++) if (cnt[k]) boxes[0].push(k);
  const ch = (k, c) => c === 0 ? (k >> 10) & 31 : c === 1 ? (k >> 5) & 31 : k & 31;
  const stat = (b) => {
    let lo = [31, 31, 31], hi = [0, 0, 0], n = 0;
    for (const k of b) { n += cnt[k]; for (let c = 0; c < 3; c++) { const v = ch(k, c); if (v < lo[c]) lo[c] = v; if (v > hi[c]) hi[c] = v; } }
    const r = [hi[0] - lo[0], hi[1] - lo[1], hi[2] - lo[2]];
    const c = r[0] >= r[1] && r[0] >= r[2] ? 0 : r[1] >= r[2] ? 1 : 2;
    return { n, c, range: r[c] };
  };
  while (boxes.length < 256) {
    let best = -1, bs = null, score = 0;
    for (let i = 0; i < boxes.length; i++) {
      if (boxes[i].length < 2) continue;
      const s = stat(boxes[i]); const sc = s.range * Math.sqrt(s.n);
      if (sc > score) { score = sc; best = i; bs = s; }
    }
    if (best < 0) break;
    const b = boxes[best].sort((a, z) => ch(a, bs.c) - ch(z, bs.c));
    let acc = 0, cut = 1;
    for (let i = 0; i < b.length; i++) { acc += cnt[b[i]]; if (acc >= bs.n / 2) { cut = Math.min(b.length - 1, Math.max(1, i + 1)); break; } }
    boxes.splice(best, 1, b.slice(0, cut), b.slice(cut));
  }
  const lut = new Uint8Array(N), pal = new Uint8Array(boxes.length * 3);
  boxes.forEach((b, i) => {
    let n = 0, r = 0, gg = 0, bb = 0;
    for (const k of b) { n += cnt[k]; r += sr[k]; gg += sg[k]; bb += sb[k]; lut[k] = i; }
    pal[i * 3] = Math.round(r / n); pal[i * 3 + 1] = Math.round(gg / n); pal[i * 3 + 2] = Math.round(bb / n);
  });
  const raw = new Uint8Array((w + 1) * h);
  for (let y = 0, p = 0, o = 0; y < h; y++) { raw[o++] = 0; for (let x = 0; x < w; x++) raw[o++] = lut[key[p++]]; }
  const zipped = new Uint8Array(await new Response(new Blob([raw]).stream().pipeThrough(new CompressionStream('deflate'))).arrayBuffer());
  const crcT = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crcT[n] = c >>> 0; }
  const crc = (buf) => { let c = 0xffffffff; for (let i = 0; i < buf.length; i++) c = crcT[(c ^ buf[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunks = [];
  const chunk = (type, data) => {
    const out = new Uint8Array(12 + data.length), dv = new DataView(out.buffer);
    dv.setUint32(0, data.length); for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
    out.set(data, 8); dv.setUint32(8 + data.length, crc(out.subarray(4, 8 + data.length))); chunks.push(out);
  };
  const ihdr = new Uint8Array(13), hv = new DataView(ihdr.buffer);
  hv.setUint32(0, w); hv.setUint32(4, h); ihdr[8] = 8; ihdr[9] = 3; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  chunks.push(new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]));
  chunk('IHDR', ihdr); chunk('PLTE', pal); chunk('IDAT', zipped); chunk('IEND', new Uint8Array(0));
  const all = new Uint8Array(chunks.reduce((s, c) => s + c.length, 0));
  let off = 0; for (const c of chunks) { all.set(c, off); off += c.length; }
  let s = ''; for (let i = 0; i < all.length; i += 0x8000) s += String.fromCharCode.apply(null, all.subarray(i, i + 0x8000));
  return btoa(s);
}
"""


def optimise(png: bytes, scale: float, page=None) -> bytes:
    try:
        from io import BytesIO

        from PIL import Image  # noqa: PLC0415
    except ImportError:
        Image = None
    if Image is not None:
        im = Image.open(BytesIO(png)).convert("RGB")
        if scale != 1:
            im = im.resize((round(im.width * scale), round(im.height * scale)), Image.LANCZOS)
        im = im.quantize(colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        out = BytesIO()
        im.save(out, "PNG", optimize=True)
        return out.getvalue()
    if page is None:
        return png
    try:
        b64 = page.evaluate(_BROWSER_OPTIMIZE_JS, {"b64": base64.b64encode(png).decode(), "scale": scale})
        return base64.b64decode(b64)
    except Exception as exc:  # noqa: BLE001 — optimisation is best effort
        print(f"[shots] optimisation skipped: {exc}", flush=True)
        return png


# ----------------------------------------------------------------------------------------------------------
# Browser
# ----------------------------------------------------------------------------------------------------------
def _install_routes(context, base: str, meta: dict) -> None:
    def guard(route):
        url = route.request.url
        if url.startswith(base) or url.startswith("data:") or url.startswith("blob:"):
            return route.fallback()
        return route.abort()  # nothing leaves 127.0.0.1

    context.route("**/*", guard)
    context.route(f"{base}/api/runtimes", lambda r: r.fulfill(json=RUNTIMES))
    context.route(f"{base}/api/sessions/live", lambda r: r.fulfill(json=meta["live"]))
    context.route(f"{base}/api/sessions/resumable", lambda r: r.fulfill(json=[]))

    def usage(route):
        resp = route.fetch()
        body = resp.json()
        if not body.get("burn_rate_usd_per_min") and route.request.url.split("/")[-2] == meta["pentest_id"]:
            body["burn_rate_usd_per_min"] = meta["burn_rate_usd_per_min"]
            body.setdefault("concurrency", {})["running"] = meta["running"]
        route.fulfill(response=resp, json=body)

    def orchestrator(route):
        resp = route.fetch()
        body = resp.json()
        body["session_id"] = meta["overseer_id"]
        body["status"] = "busy"
        route.fulfill(response=resp, json=body)

    context.route(f"{base}/api/pentests/*/usage", usage)
    context.route(f"{base}/api/pentests/*/orchestrator", orchestrator)


def _shoot(context, base: str, meta: dict, name: str, theme: str, out: Path, scale: float, width: int,
           height: int) -> Path:
    pid_key, view, prepare, tall, *rest = SHOTS[name]
    over = rest[0] if rest else {}
    height = round(height * tall)
    width, height = over.get("width", width), over.get("height", height)
    storage = {"theme": theme, "activePentestId": meta[pid_key], "activeView": view, "agentsLayout": "chats",
               "autoFocus": "0", "sidebarCollapsed": "0", "trayCollapsed": "0", **over.get("storage", {})}
    page = context.new_page()
    page.add_init_script("(() => { const s = %s; for (const k in s) localStorage.setItem(k, s[k]); })();"
                         % json.dumps(storage))
    page.clock.set_fixed_time(meta["now"])  # epoch seconds
    page.set_viewport_size({"width": width, "height": height})
    page.goto(f"{base}/?token={_DEMO_TOKEN}", wait_until="networkidle")  # sets the session cookie
    page.add_style_tag(content=NO_ANIM_CSS)
    page.evaluate("document.fonts.ready")
    if name == "workspace":
        page.evaluate("(id) => window.__sonataFocus = id", meta["workspace_session"])
    prepare(page, meta)
    with contextlib.suppress(Exception):
        page.wait_for_load_state("networkidle", timeout=5000)
    page.mouse.move(width - 2, height - 2)
    page.wait_for_timeout(300)
    clip = None
    if over.get("clip_to"):  # end the image just below this element (no empty page under the canvas)
        bottom = page.evaluate("(s) => document.querySelector(s).getBoundingClientRect().bottom", over["clip_to"])
        clip = {"x": 0, "y": 0, "width": width, "height": min(height, round(bottom) + 20)}
    png = page.screenshot(full_page=False, clip=clip)
    data = optimise(png, scale, page)
    path = out / f"{name}-{theme}.png"
    path.write_bytes(data)
    page.close()
    print(f"[shots] {path.relative_to(REPO) if path.is_relative_to(REPO) else path}  {len(data) // 1024} KB", flush=True)
    return path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Regenerate the README screenshots.")
    ap.add_argument("--out", default=str(REPO / "assets" / "screenshots"))
    ap.add_argument("--themes", default="light,dark")
    ap.add_argument("--only", default="", help=f"comma-separated subset of: {', '.join(SHOTS)}")
    ap.add_argument("--build", action="store_true", help="run `npm run build` first")
    ap.add_argument("--keep", action="store_true", help="leave the demo server (and its temp dir) running")
    ap.add_argument("--width", type=int, default=1440)
    ap.add_argument("--height", type=int, default=900)
    ap.add_argument("--scale", type=float, default=0.75,
                    help="downscale of the 2x capture before saving (0.75 -> 1.5x CSS pixels)")
    ap.add_argument("--chromium", default="", help="path to an existing Chromium / chrome-headless-shell binary")
    args = ap.parse_args(argv)

    if sys.version_info < (3, 11):
        sys.exit("Python 3.11+ is required.")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        sys.exit('Playwright is missing: pip install -e "backend[browser]" && python -m playwright install chromium')
    names = [n.strip() for n in args.only.split(",") if n.strip()] or list(SHOTS)
    unknown = [n for n in names if n not in SHOTS]
    if unknown:
        sys.exit(f"unknown shot(s): {', '.join(unknown)} (known: {', '.join(SHOTS)})")
    themes = [t.strip() for t in args.themes.split(",") if t.strip()]

    if args.build or not (FRONTEND / "dist" / "index.html").is_file():
        build_frontend()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    data_dir = Path(tempfile.mkdtemp(prefix="sonata-shots-")).resolve()
    env = _child_env(data_dir)
    proc = None
    log = None
    try:
        print(f"[shots] seeding a demo engagement in {data_dir}", flush=True)
        subprocess.run([sys.executable, str(SEED), "--data-dir", str(data_dir), "--backend", str(BACKEND)],
                       cwd=data_dir, env=env, check=True)
        meta = json.loads((data_dir / "demo_meta.json").read_text(encoding="utf-8"))
        port = _free_port()
        base = f"http://127.0.0.1:{port}"
        log = open(data_dir / "server.log", "w", encoding="utf-8")  # noqa: SIM115
        proc = subprocess.Popen([sys.executable, "-m", "app.cli", "serve", "--host", "127.0.0.1", "--port", str(port)],
                                cwd=data_dir, env=env, stdout=log, stderr=subprocess.STDOUT)
        _wait_health(base, proc)
        print(f"[shots] backend up at {base}", flush=True)

        with sync_playwright() as pw:
            launch = {"headless": True}
            if args.chromium:
                launch["executable_path"] = args.chromium
            browser = pw.chromium.launch(**launch)
            for theme in themes:
                context = browser.new_context(viewport={"width": args.width, "height": args.height},
                                              device_scale_factor=2, color_scheme=theme if theme in ("light", "dark") else None,
                                              locale="en-US", timezone_id="UTC", reduced_motion="reduce")
                _install_routes(context, base, meta)
                for name in names:
                    try:
                        _shoot(context, base, meta, name, theme, out, args.scale, args.width, args.height)
                    except Exception as exc:  # noqa: BLE001 — keep going, report at the end
                        print(f"[shots] FAILED {name}-{theme}: {exc}", flush=True)
                    _assert_nothing_live(base, f"{name}-{theme}")
                context.close()
            browser.close()

        live = json.loads(_get(f"{base}/api/sessions/live"))
        if live:
            print(f"[shots] WARNING: the backend reports {len(live)} live session(s)", flush=True)
        else:
            print("[shots] backend reports no live agent session (nothing was launched)", flush=True)
        if args.keep:
            print(f"[shots] --keep: server still running at {base} (pid {proc.pid}); data in {data_dir}", flush=True)
            return 0
    finally:
        if not args.keep:
            if proc is not None and proc.poll() is None and os.name == "nt":
                # the whole tree, so nothing the backend started can outlive it
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, check=False)
            if proc is not None and proc.poll() is None:
                proc.terminate()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=15)
                if proc.poll() is None:
                    proc.kill()
            if log is not None:
                log.close()
            shutil.rmtree(data_dir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
