"""Run the Claude Code CLI INSIDE a pentest's Docker sandbox (sandbox.py "sandboxed workers").

Mechanism (verified in claude_agent_sdk 0.2.189 and 0.2.198):
  * ``ClaudeSDKClient(options, transport=...)`` accepts a custom Transport (claude_agent_sdk/client.py,
    ``ClaudeSDKClient.__init__`` / ``_connect_inner``: a supplied transport is used instead of the default).
  * We subclass the SDK's own ``SubprocessCLITransport`` (claude_agent_sdk/_internal/transport/subprocess_cli.py)
    and override ONLY ``_build_command``: the SDK builds ``[cli_path, --output-format stream-json, …]`` exactly
    as usual and we swap ``cli_path`` for ``docker exec -i … sonata-<pid> setsid -w sh -c … claude``. stdin /
    stdout stay the SDK's stream-json channel, so the in-process MCP tools (the ``hitl`` server) and the
    PreToolUse / PostToolUse hooks keep working over the control protocol.
  * Why not a shim via ``ClaudeAgentOptions.cli_path``: on Windows the SDK REFUSES a .bat/.cmd ``cli_path``
    (``_reject_windows_batch_cli`` — cmd.exe re-parses arguments, CVE-2024-27980 class), and ``cli_path`` cannot
    carry the ``exec …`` prefix. ``cli_path`` is set to the docker binary (a native exe) instead.
  * ``close()`` additionally SIGKILLs the CLI's process group inside the container (killing the local
    ``docker exec`` client alone would leave it running).
  * Path translation: outbound frames (user turns, control responses) map host workspace paths → /workspace;
    inbound frames (assistant text, tool inputs our hooks/MCP tools see) map /workspace → the host path.
  * Authentication (:mod:`app.claude_auth`): the operator's ~/.claude login file is NOT mounted (the CLI would
    rotate its refresh token and log the host out). The worker uses an Anthropic API key / gateway key, else a
    long-lived ``claude setup-token`` token put into the docker client's environment (``options.env``) and
    forwarded BY NAME; with neither, the worker is refused unless the operator opted into the old mount.

``SubprocessCLITransport`` is an SDK-internal class: if a future SDK moves it, :func:`transport_for` raises
SandboxError (fail closed) rather than silently running the CLI on the host.
"""

from __future__ import annotations

import json
import logging
from dataclasses import replace
from typing import Any, AsyncIterator, Callable

from . import sandbox as _sandbox

log = logging.getLogger("claude_sandbox")

try:  # pragma: no cover - import guard (SDK internals)
    from claude_agent_sdk._internal.transport.subprocess_cli import SubprocessCLITransport as _Base
    _IMPORT_ERR: Exception | None = None
except Exception as _e:  # noqa: BLE001
    _Base = object  # type: ignore[assignment,misc]
    _IMPORT_ERR = _e

# The helper ClaudeSDKClient applies to the options of its default transport (routes can_use_tool permission
# prompts over stdio). It moved between SDK releases, and it is optional here: a missing helper must not
# disable the transport above (it did, when one import guarded both — SDK 0.2.198).
_configure_can_use_tool: Callable[[Any], Any] | None = None
for _mod, _name in (("claude_agent_sdk._internal.permissions", "configure_can_use_tool"),  # >= 0.2.198
                    ("claude_agent_sdk.types", "_configure_can_use_tool")):              # older releases
    try:  # pragma: no cover - import guard (SDK internals)
        _configure_can_use_tool = getattr(__import__(_mod, fromlist=[_name]), _name)
        break
    except Exception:  # noqa: BLE001
        continue


def map_strings(obj: Any, fn: Callable[[str], str]) -> Any:
    """Apply `fn` to every string inside a JSON-like value (dict keys untouched)."""
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [map_strings(v, fn) for v in obj]
    if isinstance(obj, dict):
        return {k: map_strings(v, fn) for k, v in obj.items()}
    return obj


async def _empty() -> AsyncIterator[dict[str, Any]]:
    return
    yield {}  # pragma: no cover


class SandboxedCLITransport(_Base):  # type: ignore[misc,valid-type]
    """The SDK's subprocess transport, with the CLI exec'd inside the pentest's container."""

    def __init__(self, options: Any, plan: _sandbox.CliPlan) -> None:
        from . import claude_auth

        # Decide the credential BEFORE anything starts (SandboxError = refuse; the message never holds a secret).
        # The SDK starts the docker client with {**os.environ, **options.env}: the token (when it is the
        # credential in use) goes into options.env, and is removed from it in every other mode.
        self._auth = claude_auth.sandbox_auth(self._base_env(options))
        if self._auth.refusal:
            raise _sandbox.SandboxError(self._auth.refusal)
        plan.mount_creds = self._auth.mount
        if not self._auth.mount:
            # Full control runs the CLI as root with HOME=/home/sonata: make sure no stale login file there can
            # be picked up (or refreshed) instead of the env credential. Fixed text, never agent input.
            plan.pre = f'rm -f "{_sandbox.SANDBOX_HOME}/.claude/.credentials.json" 2>/dev/null'
        env = self._auth.apply(dict(getattr(options, "env", None) or {}))
        opts = replace(options, cli_path=plan.docker(), env=env)  # a native exe: passes _reject_windows_batch_cli
        if _configure_can_use_tool is not None:
            opts = _configure_can_use_tool(opts)  # what ClaudeSDKClient does for its default transport
        super().__init__(prompt=_empty(), options=opts)
        self._plan = plan
        self._exec_id: str | None = None

    def _build_command(self) -> list[str]:
        cmd = super()._build_command()  # [docker, --output-format, stream-json, …] — the SDK's own flags
        argv, self._exec_id = self._plan.argv([_sandbox.CLI_SPECS["claude"].cmd, *cmd[1:]], self._cli_env())
        return argv

    @staticmethod
    def _base_env(options: Any) -> dict[str, str]:
        import os

        from . import envguard
        return {**os.environ, **envguard.runtime_auth("claude"),
                **{k: str(v) for k, v in (getattr(options, "env", None) or {}).items() if v is not None}}

    def _cli_env(self) -> dict[str, str]:
        """The environment the SDK starts the `docker exec` client with: os.environ (quarantined) + the runtime's
        own credential + `options.env` (ENABLE_TOOL_SEARCH, a gateway URL…).
        Variables cross into the container BY NAME (sandbox.cli_env_names), so their names must be known here —
        with only os.environ, every `options.env` setting silently stayed outside the container. The Claude
        token is present only when it is the credential in use (claude_auth.SandboxAuth.apply)."""
        env = self._base_env(self._options)
        auth = getattr(self, "_auth", None)
        if auth is not None:
            env = auth.apply(env)
        # The CLI's own subprocess scrub needs bubblewrap, which cannot run in the hardened container (no
        # capabilities, no user namespaces) and makes the CLI refuse to start. It is not needed there: the
        # container only ever receives the scrubbed, by-name environment built above.
        env.pop("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB", None)
        return env

    async def connect(self) -> None:
        import anyio

        await anyio.to_thread.run_sync(self._plan.ensure)  # create/reuse the container (SandboxError = refuse)
        await super().connect()

    async def write(self, data: str) -> None:
        try:
            obj = json.loads(data)
        except (TypeError, ValueError):
            return await super().write(data)
        nl = "\n" if data.endswith("\n") else ""
        await super().write(json.dumps(map_strings(obj, self._plan.to_container)) + nl)

    def read_messages(self) -> AsyncIterator[dict[str, Any]]:
        return self._to_host(super().read_messages())

    async def _to_host(self, it: AsyncIterator[dict[str, Any]]) -> AsyncIterator[dict[str, Any]]:
        async for m in it:
            yield map_strings(m, self._plan.to_host)

    async def close(self) -> None:
        try:
            await super().close()
        finally:
            if self._exec_id:
                import anyio

                exec_id, self._exec_id = self._exec_id, None
                await anyio.to_thread.run_sync(self._plan.kill, exec_id)


def transport_for(options: Any, pentest_id: str | None) -> Any:
    """A SandboxedCLITransport when this pentest's sandbox contains the Claude worker, else None (host — the
    SDK's default transport). Raises SandboxError for a strict-mode refusal or a missing SDK internal."""
    plan = _sandbox.cli_plan_for(pentest_id, "claude", str(getattr(options, "cwd", "") or "") or None)
    if plan is None:
        return None
    if _IMPORT_ERR is not None:
        raise _sandbox.SandboxError(
            "REFUSED: this claude-agent-sdk version does not expose SubprocessCLITransport, so the Claude worker "
            f"cannot be run inside the Docker sandbox ({_IMPORT_ERR}). Nothing was started.")
    return SandboxedCLITransport(options, plan)
