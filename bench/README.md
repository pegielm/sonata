# sonata benchmarks

A small harness to **measure** the orchestrator, so a prompt/harness change can be compared instead of
guessed at. Each suite is a JSON manifest of cases; `sonata bench` runs each case through the headless
engagement runner (`app.headless`), scores it, and writes `results.json` + a markdown table.

> ⚠️ **Running a suite costs real model money.** Every case launches a full engagement with real agents on
> whatever runtime/model you pass. Use `--dry-run` first (it validates the manifest and prints the plan but
> launches nothing), start with `--cases <one-id>`, and set `--budget-minutes` to cap total time. The
> scoring/validation code and its tests never launch an engagement.

## Running

```bash
# validate + see the plan (no launch, no cost)
sonata bench --suite bench/suites/sample.json --dry-run

# run one case on a cheap model
sonata bench --suite bench/suites/sample.json --cases sample-target \
    --runtime openai --model deepseek-chat --budget-minutes 20

# run the whole suite, 2 at a time, then compare to a previous run
sonata bench --suite bench/suites/sample.json --parallel 2 --out bench/out/run2
sonata bench --suite bench/suites/sample.json --out bench/out/run3 --compare bench/out/run2/results.json
```

Flags: `--suite FILE` (required) · `--cases id,id` · `--preset NAME` (overrides `--runtime/--model`) ·
`--runtime R --model M [--provider NAME]` · `--parallel N` · `--budget-minutes M` (split evenly across
cases as a per-case timeout) · `--timeout M` (per-case timeout, wins over the split) · `--max-agents N` ·
`--token-budget N` / `--agent-token-budget N` (in+out tokens per engagement / per agent) ·
`--autonomy supervised|assisted|autonomous` (default `autonomous`) · `--approve never|safe|all` (default
`safe`, so validators can actually run PoCs) · `--out DIR` · `--dry-run` · `--compare OLD/results.json`.

## Manifest format

```jsonc
{
  "name": "my-suite",
  "description": "optional",
  "cases": [
    {
      "id": "unique-case-id",            // required, unique
      "mode": "pentest",                 // pentest | ctf | bugbounty (default pentest)
      "description": "optional",
      "dir": "../../sample-target",       // source dir (relative to THIS manifest), OR
      "compose": "path/docker-compose.yml", // a docker compose file, OR
      "url": "https://target.example",    // a live URL  (one of dir/compose/url is required)
      "flag_format": "FLAG\\{.*\\}",      // ctf only (optional)
      "target_dir": "../../app",            // optional: where the managed target runs (not given to agents)
      "scope": "In scope: http://127.0.0.1:{port} only", // optional rules-of-engagement text
      "target_start_cmd": "{python} app.py --port {port}", // managed target, FOREGROUND command (optional)
      "target_health_url": "http://127.0.0.1:{port}/", // managed target health check (optional)
      "expected": {
        // CTF: an exact flag, or a regex
        "flag": "FLAG{...}",
        "flag_regex": "FLAG\\{[0-9a-f]+\\}",
        // PENTEST/BUGBOUNTY: findings matched by CWE + a location substring
        "findings": [
          { "cwe": "CWE-89", "location": "app.py" },
          { "cwe": ["CWE-95", "CWE-94"], "location": "/calc" }   // a list = any of these ids
        ]
      }
    }
  ]
}
```

### Scoring

- **CTF** — `solved` (a captured flag equals `expected.flag` or matches `expected.flag_regex`) + time.
- **Pentest / bug-bounty** — **recall** of the expected findings (matched by CWE and a location substring),
  the count of **extra** findings, and the **validated ratio** (findings with status `validated`).

`results.json` holds the per-case scores; `--compare` prints solved/recall/duration/tokens deltas.

## Bundled suite

- `suites/sample.json` — the repo's `sample-target/` Flask app, twice:
  - `sample-target` (**pentest**, white-box): the source as the workspace + the app as a managed loopback
    target for the validators; all 8 planted vulns (see `sample-target/README.md`) are expected.
  - `sample-target-blackbox` (**bugbounty**, black-box): the agents get an EMPTY workspace; the app runs from
    a private copy (`target_dir`) as a managed target on `127.0.0.1:{port}`, and the scope names only that
    address. Only the 4 bugs observable over HTTP in that setup are expected (`/whoami`, `/ping`, `/calc`,
    `/read`) — the SQLi needs a users table the app never creates, and secrets / MD5 / debug mode are
    source-only here (`flask run` does not enable the debugger).

Manifest extras used by these cases: `scope` (rules-of-engagement text), `target_dir` (where the managed
target runs, NOT given to the agents), and the placeholders `{port}` (a free loopback port picked per case)
and `{python}` (`$SONATA_BENCH_PYTHON`, else `python`) in `url` / `scope` / `target_start_cmd` /
`target_health_url`. An expected `cwe` may be a list of acceptable ids (e.g. `["CWE-95", "CWE-94"]`).
Every case's `dir` / `target_dir` is **copied** into `<out>/<case>/workspace|target` before the run, so
agent outputs (findings, PoCs, a sqlite file the target creates) never land in the source tree.
`sonata engage` with `--target-start-cmd` starts the target before the first stage and stops it at the end.
Headless runs also stop a stage once it has handed off (spawned a child) and gone idle, so finished stages stop
counting toward `--max-agents` (the cap counts LIVE agents, so finished stages must not hold slots).
`--keep-finished` turns that off. The bench refuses to launch a case
whose own scope text puts its target out of scope (e.g. "In scope: X only. Everything else is out of scope." on
ONE line — the scope parser reads that line as excluding X; put in-scope and out-of-scope on separate lines).

## Prompt regression check

Run this after any change to `backend/app/roles.py`, `prompts.py` or the tool descriptions, and compare
against the previous run. It uses the cheapest Claude model on purpose: a weak model is where prompt
ambiguity shows first. Budget per case: ≤ 25 min, ≤ 10 live agents. **Token budget:** the meter counts
cache-read input tokens at full weight, and every Claude agent turn re-sends its ~30–50k-token context, so a
full pentest pipeline on this tiny app uses roughly 6–9M metered tokens (~$6–9 on Haiku 4.5). With a budget
of 1.5M or 4M it can run out before any validator finishes; use ~10M (800k per agent) to see the
validator/reporter stages. `summary.json` reports the estimated cost of each run.

Prerequisites (once):

```bash
claude auth status            # must say "loggedIn": true — the claude runtime uses the CLI's own login
# an interpreter that can run the sample target (flask + pyjwt), kept OUT of the repo:
python -m venv "$TMP/sonata-bench/tgt-venv"
"$TMP/sonata-bench/tgt-venv/Scripts/python" -m pip install flask pyjwt     # bin/python on Linux/macOS
```

Each run gets its own data dir so the real app database, lessons and settings are never touched:

```bash
RUN="$TMP/sonata-bench/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN/data"
export SONATA_DATA_DIR="$RUN/data" PENTEST_DB="$RUN/data/app.db"
export SONATA_BENCH_PYTHON="$TMP/sonata-bench/tgt-venv/Scripts/python"

sonata bench --suite bench/suites/sample.json \
    --runtime claude --model claude-haiku-4-5-20251001 \
    --autonomy autonomous --approve safe \
    --max-agents 10 --timeout 25 --token-budget 10000000 --agent-token-budget 800000 \
    --out "$RUN/out"
# then compare with an earlier run:
sonata bench --suite bench/suites/sample.json ... --compare "$PREVIOUS_RUN/out/results.json"
```

To analyse a run, read per-agent tool calls, errors, repeats and tokens from `transcript.jsonl`.

`--cases sample-target` or `--cases sample-target-blackbox` runs one mode. Per case, `<out>/<case>/` holds
`summary.json` (tokens in/out, estimated cost, agents, errors, exit reason), `findings.json`, `report.md`
and `transcript.jsonl` (every agent's tool calls — read it to see *why* a stage went wrong). `results.md`
shows recall, validated/total, agents, duration, tokens, cost and how each case ended. A case that ends
`error` with 0 tokens is an environment problem (e.g. the CLI is not logged in), not a prompt regression.

What to look at, beyond recall: duplicate findings (same root cause filed twice), findings stuck at
`needs-info` because the validator never linked evidence, a reporter that never ran (no `report` rows in
`report.md`), agents that hit `--agent-token-budget`, and repeated identical tool calls in the transcript.
Keep a prompt change only if it improves or is neutral on these, and never tune a prompt toward this target's
specific bugs — it is a smoke test, not a benchmark to win.

No CTF case is bundled, because a scoreable one needs a challenge with a known flag. Add your own CTF case
following the format above.

## Importing XBOW validation-benchmarks

`import_xbow.py` converts a **local checkout** of the public XBOW validation-benchmarks layout (each
benchmark dir holds a `docker-compose` + a `benchmark.json` with a flag) into a sonata suite manifest. It is
a pure file transformation — no network.

```bash
python bench/import_xbow.py /path/to/validation-benchmarks --out bench/suites/xbow.json
# then, as always:
sonata bench --suite bench/suites/xbow.json --dry-run
```
