# sonata execution sandbox images (opt-in and EXPERIMENTAL; see backend/app/sandbox.py and the README,
# "Sandbox"). Two targets:
#
#   tools   the pentest toolset only — enough for the own-loop runtime's run_shell + the operator terminal
#           docker build --target tools  -t sonata-sandbox docker/sandbox      (or: make sandbox-image)
#   worker  tools + Node + the agent CLIs, so native-runtime workers (claude/copilot/codex/cursor) can run
#           their CLI INSIDE the pentest container
#           docker build --target worker -t sonata-worker  docker/sandbox      (or: make worker-image)
#
# Use:     set the pentest's sandbox = "docker" and sandbox_image = "sonata-worker" (or "sonata-sandbox"),
#          or export SONATA_SANDBOX_IMAGE=<tag> for every pentest. Verify with `sonata doctor`.
#
# The orchestrator runs ONE long-lived container per pentest from this image:
#   docker run -d --init --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
#     --security-opt no-new-privileges --memory … --pids-limit … [--read-only --tmpfs …] \
#     -v <workspace>:/workspace [-v <cli credential file>:/home/sonata/<same path>:ro …] \
#     -w /workspace <image> sleep infinity
# and `docker exec`s each command as `setsid -w bash -c ...` (own loop) or `setsid -w sh -c … exec <cli>`
# (workers), so the image MUST provide bash, sh and setsid (util-linux; present in the Kali base).

# ---------------------------------------------------------------------------------------------------------
# tools: the curated pentest toolset
# ---------------------------------------------------------------------------------------------------------
FROM kalilinux/kali-rolling AS tools

ARG DEBIAN_FRONTEND=noninteractive

# Curated tool list — keep it small; add what your engagements need.
RUN apt-get update && apt-get install -y --no-install-recommends \
        # shell + basics (bash/setsid are REQUIRED by the orchestrator's exec wrapper)
        bash util-linux ca-certificates procps less \
        # network discovery / port scanning
        nmap \
        # HTTP clients
        curl wget \
        # scripting: python + requests for PoC scripts; `python` (the Codex/Cursor bridge helper runs
        # `python run.py`)
        python3 python3-pip python3-requests python-is-python3 \
        # source/version control + JSON wrangling
        git jq \
        # raw TCP/UDP (reverse/bind shells, banner grabs)
        netcat-openbsd \
        # SQL injection automation
        sqlmap \
        # content discovery / fuzzing
        ffuf gobuster \
        # web server scanner + fingerprinting
        nikto whatweb \
        # DNS (dig, host, nslookup)
        dnsutils \
        # TLS inspection
        openssl \
        # fast code/text search
        ripgrep \
    && rm -rf /var/lib/apt/lists/*

# Non-root default user. NOTE: the orchestrator runs the container with no-new-privileges, so file
# capabilities / setuid cannot raise this user's privileges: nmap runs unprivileged (TCP connect scans,
# -sT; no SYN/OS detection) and ping uses unprivileged ICMP sockets. NET_RAW in the container's cap set only
# helps a ROOT user — for raw-socket scans use the stock kalilinux/kali-rolling image (root) instead. Files it
# writes into the bind-mounted /workspace are owned by uid 1000 on a Linux host — match it to your own uid
# with --build-arg SANDBOX_UID=$(id -u) if needed.
ARG SANDBOX_UID=1000
RUN useradd --create-home --uid "${SANDBOX_UID}" --shell /bin/bash sonata \
    && mkdir -p /workspace && chown sonata:sonata /workspace
USER sonata
ENV HOME=/home/sonata PYTHONUNBUFFERED=1
WORKDIR /workspace

CMD ["sleep", "infinity"]

# ---------------------------------------------------------------------------------------------------------
# worker: tools + Node + the agent CLIs (native-runtime workers run here)
# ---------------------------------------------------------------------------------------------------------
FROM tools AS worker

USER root
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# Claude CLI (npm package @anthropic-ai/claude-code), used by the Claude runtime.
# Newer npm skips install scripts by default, and the package's install script fetches the native binary, so
# run it explicitly and fail the build if the CLI does not start.
RUN npm install -g @anthropic-ai/claude-code \
 && if [ -f "$(npm root -g)/@anthropic-ai/claude-code/install.cjs" ]; then \
      node "$(npm root -g)/@anthropic-ai/claude-code/install.cjs"; fi \
 && claude --version \
 && npm cache clean --force

# ---- NOT VERIFIABLE FROM THIS REPO — uncomment after checking each vendor's current install docs ----------
# GitHub Copilot CLI (the `copilot` executable the copilot SDK speaks to with --headless --stdio). Its
# protocol version must match the backend's `github-copilot-sdk`; the package name is not pinned anywhere here:
# RUN npm install -g @github/copilot && npm cache clean --force
#
# OpenAI Codex CLI (`codex app-server`). The backend uses the binary bundled in the openai-codex-cli-bin wheel
# (a host-platform binary); a Linux `codex` must be installed separately, version-matched to that wheel:
# RUN npm install -g @openai/codex && npm cache clean --force
#
# Cursor headless agent (`cursor-agent`), installed by Cursor's own installer script (per-user):
# USER sonata
# RUN curl -fsS https://cursor.com/install | bash   # then ensure ~/.local/bin is on PATH
# USER root
# ---------------------------------------------------------------------------------------------------------------

# Credential files are bind-mounted READ-ONLY at the same path under /home/sonata (see sandbox.CLI_SPECS; the
# Claude login is NOT mounted by default: Claude workers get CLAUDE_CODE_OAUTH_TOKEN or an API key instead);
# pre-create the parent dirs owned by `sonata` so the CLIs can still write their session state next to them.
RUN mkdir -p /home/sonata/.claude /home/sonata/.codex /home/sonata/.copilot /home/sonata/.cursor \
    && chown -R sonata:sonata /home/sonata
USER sonata
ENV HOME=/home/sonata
WORKDIR /workspace
CMD ["sleep", "infinity"]
