"""The spine: a normalized AgentEvent schema.

Every provider (Claude / Gemini / Ollama) and every workflow stage normalizes into
this single discriminated union. The UI, persistence, and human-in-the-loop all speak
only AgentEvent.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, Field, TypeAdapter


class AssistantText(BaseModel):
    kind: Literal["assistant_text"] = "assistant_text"
    session_id: str
    text: str
    delta: bool = True


class Thinking(BaseModel):
    kind: Literal["thinking"] = "thinking"
    session_id: str
    text: str


class ToolCall(BaseModel):
    kind: Literal["tool_call"] = "tool_call"
    session_id: str
    call_id: str
    name: str
    input: dict[str, Any] = Field(default_factory=dict)
    server_name: str | None = None


class ToolResult(BaseModel):
    kind: Literal["tool_result"] = "tool_result"
    session_id: str
    call_id: str
    output: str
    is_error: bool = False
    structured_output: Any | None = None
    content_type: str | None = None
    server_name: str | None = None


class PermissionRequest(BaseModel):
    kind: Literal["permission_request"] = "permission_request"
    session_id: str
    request_id: str
    tool: str
    input: dict[str, Any] = Field(default_factory=dict)
    reason: str


class AskUser(BaseModel):
    kind: Literal["ask_user"] = "ask_user"
    session_id: str
    request_id: str
    question: str


class Status(BaseModel):
    kind: Literal["status"] = "status"
    session_id: str
    state: Literal["running", "waiting_user", "idle", "paused", "done", "error", "stopped"]


class ErrorEvent(BaseModel):
    kind: Literal["error"] = "error"
    session_id: str
    message: str


class Done(BaseModel):
    kind: Literal["done"] = "done"
    session_id: str
    summary: str


class Finding(BaseModel):
    kind: Literal["finding"] = "finding"
    session_id: str
    finding: dict[str, Any]


class Model(BaseModel):
    kind: Literal["model"] = "model"
    session_id: str
    model: str | None = None


class Usage(BaseModel):
    """CUMULATIVE token counters for one adapter instance. `in_tokens` = ALL prompt tokens — fresh input PLUS
    cache reads PLUS cache writes (unchanged meaning for runtimes without a breakdown). The optional
    `cache_read_tokens` / `cache_write_tokens` are cumulative SUBSETS of `in_tokens` (None = not reported by
    this runtime → budgets meter every input token at full weight). See budget.py for the weighting."""

    kind: Literal["usage"] = "usage"
    session_id: str
    context_tokens: int = 0
    context_max: int = 0
    in_tokens: int = 0
    out_tokens: int = 0
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None


class Data(BaseModel):
    """A structured row written into the per-pentest knowledge store (the blackboard)."""

    kind: Literal["data"] = "data"
    session_id: str
    entry: dict[str, Any]


class UserText(BaseModel):
    """A user-typed turn into a session (chat / overseer / agent follow-up). Published so the operator's
    side of the conversation is part of the durable transcript and rebuilds on replay."""

    kind: Literal["user_text"] = "user_text"
    session_id: str
    text: str
    pentest_id: str | None = None


class Spawned(BaseModel):
    """An agent spawned a sub-agent. The UI creates the child window + a map edge from
    the parent. `session_id` is the CHILD's id (the new session this event announces). Every session
    (incl. roots, chat, overseer) emits one so the transcript is self-describing on replay —
    `session_kind` carries chat/overseer/agent so a replayed assistant isn't rebuilt as an agent window."""

    kind: Literal["spawned"] = "spawned"
    session_id: str
    name: str
    role: str | None = None
    session_kind: str = "agent"  # agent | chat | overseer (the Session.kind to rebuild)
    parent_id: str | None = None
    handover: str | None = None
    handover_refs: list[str] = Field(default_factory=list)  # ids of upstream entries handed to this child
    model: str | None = None
    pentest_id: str | None = None


class SetupUpdate(BaseModel):
    """The guided-SETUP agent changed the draft engagement's configuration (agent_setup.update_setup /
    apply_fix). The UI applies `patch` to its local draft and refreshes the preflight panel. `patch` holds
    top-level pentest fields; a roster change appears as `agents` (a full list). Like Spawned/UserText it is
    published as a dict and is not part of the discriminated AgentEvent union."""

    kind: Literal["setup_update"] = "setup_update"
    session_id: str
    pentest_id: str | None = None
    patch: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = None


AgentEvent = Annotated[
    Union[
        AssistantText,
        Thinking,
        ToolCall,
        ToolResult,
        PermissionRequest,
        AskUser,
        Status,
        ErrorEvent,
        Done,
        Finding,
        Model,
        Usage,
        Data,
    ],
    Field(discriminator="kind"),
]

# Adapter for (de)serializing any AgentEvent — used by the graph stream + WS layer.
AgentEventAdapter: TypeAdapter[AgentEvent] = TypeAdapter(AgentEvent)


def dump(event: BaseModel) -> dict[str, Any]:
    """Serialize a concrete event model to a plain dict for the stream/WS."""
    return event.model_dump()
