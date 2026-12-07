"""SDK session execution, message streaming, and token tracking.

Encapsulates all interactions with the Claude Agent SDK ``query`` function.
Processes streamed messages (assistant text, tool use, results) and reports
token usage and tool activity to the dashboard.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shutil
import sys
from collections.abc import AsyncIterator, Callable
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import claude_agent_sdk
from claude_agent_sdk import ClaudeAgentOptions, query
from claude_agent_sdk.types import (
    AssistantMessage,
    ResultMessage,
    SystemMessage,
    TextBlock,
    ThinkingBlock,
    ToolResultBlock,
    ToolUseBlock,
)
from rich.text import Text

from mulder.job_status import SCOPE_ENV, submission_scope
from mulder.orchestrator.budget import TokenBudget
from mulder.orchestrator.display import InvestigationDashboard
from mulder.orchestrator.errors import (
    FATAL_ERRORS,
    AuthenticationError,
    ManagedMCPError,
    ModelNotAvailableError,
    OutOfCreditError,
)
from mulder.orchestrator.managed_host import CLI_ENV, OWNER_ENV, PYTHON_ENV
from mulder.orchestrator.managed_mcp import ManagedMCP
from mulder.orchestrator.models import ModelConfig
from mulder.orchestrator.proxy import ModelSettings, is_proxy_model
from mulder.orchestrator.types import EffortLevel, PhaseResult, extract_json_from_text
from mulder.patterns import DB_DIR_ENV_VAR
from mulder.report.provenance import RUN_ID_ENV
from mulder.server.managed_access import TOOL_PREFIX, tool_name
from mulder.server.managed_protocol import TOKEN_ENV
from mulder.server.tool_access import ALL_ROLES, ALLOWED_TOOLS_ENV, get_tools_for_role

logger = logging.getLogger(__name__)
scope_attestations: ContextVar[set[str] | None] = ContextVar("scope_attestations", default=None)


@dataclass
class _MessageStats:
    """What one ``AssistantMessage`` contributed to the running session totals."""

    in_tokens: int = 0
    out_tokens: int = 0
    tool_calls: int = 0
    hit_context: bool = False
    thinking_blocks: int = 0
    thinking_chars: int = 0
    #: A non-empty text block (after markup trimming) or a tool call.
    has_output: bool = False
    msg_id: str | None = None


_MCP_SERVER_NAME: str = "mulder"
_MCP_TOOL_PREFIX: str = f"mcp__{_MCP_SERVER_NAME}__"

#: Sessions that start without their MCP tools are aborted at the CLI's
#: ``init`` message and respawned this many times in total.
_MCP_CONNECT_ATTEMPTS: int = 3

#: Claude Code's tool search (default ``auto``) defers MCP tools behind a
#: ``ToolSearch`` tool once their schemas pass a context threshold, at which
#: point the model no longer sees the role's tool list. Every mulder role is
#: defined by exactly which tools the model sees, so deferral is off.
_SESSION_ENV: dict[str, str] = {"ENABLE_TOOL_SEARCH": "false"}


def off_role_tools(allowed_tools: list[str]) -> list[str]:
    """Return every registered mulder MCP tool that is not in *allowed_tools*.

    ``ClaudeAgentOptions.allowed_tools`` only auto-approves permissions, and
    ``bypassPermissions`` already approves everything, so on its own the
    role allowlist restricts nothing. ``disallowed_tools`` is the option that
    removes tools from the model's context, so the complement of the
    allowlist is what makes the allowlist real.

    Args:
        allowed_tools: Fully qualified tool names the session may use.

    Returns:
        Sorted MCP tool names the session must not see.
    """
    allowed = frozenset(allowed_tools)
    return [t for t in get_tools_for_role(ALL_ROLES) if t not in allowed]


def _missing_mcp_tools(init: SystemMessage, expected: set[str]) -> str:
    """Explain why the CLI's ``init`` message lacks the session's MCP tools.

    Args:
        init: The ``system``/``init`` message emitted before the first turn.
        expected: Fully qualified mulder tool names the session relies on.

    Returns:
        Empty string when the server is connected and every expected tool
        is present, otherwise a one-line reason for the dashboard and log.
    """
    servers = init.data.get("mcp_servers") or []
    status = next(
        (
            s.get("status")
            for s in servers
            if isinstance(s, dict) and s.get("name") == _MCP_SERVER_NAME
        ),
        None,
    )
    if status != "connected":
        return f"MCP server '{_MCP_SERVER_NAME}' status={status or 'not configured'}"
    missing = sorted(expected - set(init.data.get("tools") or []))
    if missing:
        return f"{len(missing)} allowed tool(s) absent from session (e.g. {missing[0]})"
    return ""


def builtin_tools(init: SystemMessage) -> list[str]:
    """Return the non-MCP (Claude Code built-in) tools an ``init`` message lists.

    Sessions run with ``tools=[]``, so this should be empty; anything here
    means the CLI's built-in handling drifted and the model can read
    evidence, write the workspace or reach the network outside the audit
    log.

    Args:
        init: The ``system``/``init`` message emitted before the first turn.

    Returns:
        Sorted tool names that do not start with ``mcp__``.
    """
    return sorted(t for t in init.data.get("tools") or [] if not t.startswith("mcp__"))


_AUTH_PATTERNS: tuple[str, ...] = (
    "not logged in",
    "please run /login",
    "invalid api key",
    "invalid x-api-key",
    "authentication_error",
    "could not authenticate",
    "permission denied",
    "accessdeniedexception",
)

_MODEL_PATTERNS: tuple[str, ...] = (
    "is not available on your",
    "model is not available",
    "is not available in your",
    "model not found",
    "you could try using",
)

#: Provider phrasings that mean the account has no credit or has hit a hard
#: spending cap, so no later request can succeed. Anthropic: "Your credit
#: balance is too low to access the Anthropic API", error type
#: ``billing_error`` (HTTP 402), "You have reached your specified API usage
#: limits". OpenAI-compatible: error code ``insufficient_quota`` (sent as HTTP
#: 429), "Billing hard limit has been reached". OpenRouter and DeepSeek (HTTP
#: 402): "Insufficient credits", "Insufficient Balance". LiteLLM proxy
#: budgets: "Budget has been exceeded!", "ExceededBudget:", and for a
#: per-model budget "... exceeded budget for model=<model>".
#:
#: Deliberately absent, because providers also use them for per-minute limits
#: that clear on their own: "rate limit", "too many requests", "quota
#: exceeded", "exceeded your current quota", and the bare word "billing".
_CREDIT_PATTERNS: tuple[str, ...] = (
    "credit balance is too low",
    "credit balance too low",
    "billing_error",
    "api usage limits",
    "insufficient_quota",
    "billing hard limit",
    "insufficient credit",
    "insufficient balance",
    "budget has been exceeded",
    "exceededbudget",
    "exceeded budget for model",
    "payment required",
)

#: HTTP status for "Payment Required"; unlike 429 it is never transient.
_PAYMENT_REQUIRED = 402


#: Provider phrasings for a request that no longer fits the model's context
#: window. Anthropic: "prompt is too long: N tokens > M maximum" and "input
#: length and `max_tokens` exceed context limit". Bedrock Claude: "Input is
#: too long for requested model". OpenAI-compatible providers and Bedrock
#: open-weight models via LiteLLM: "This model's maximum context length is N
#: tokens" with error code ``context_length_exceeded``. Claude Code's own
#: stop reason: "The model has reached its context window limit".
_CONTEXT_PATTERNS: tuple[str, ...] = (
    "prompt is too long",
    "input is too long",
    "exceed context limit",
    "maximum context length",
    "context_length_exceeded",
    "context window limit",
)


def _is_context_exhausted(text: str) -> bool:
    """Return True when *text* is a provider's context-overflow rejection.

    Args:
        text: Error message or streamed text content.

    Returns:
        True if any known overflow phrasing appears (case-insensitive).
    """
    lower = text.lower()
    return any(pattern in lower for pattern in _CONTEXT_PATTERNS)


#: ``ResultMessage.subtype`` the CLI emits when the agent loop stopped at
#: ``max_turns`` without a final answer. The SDK then raises a ``ResultError``
#: carrying the same subtype ("Claude Code returned an error result: Reached
#: maximum number of turns (N)").
_MAX_TURNS_SUBTYPE = "error_max_turns"


def _is_turns_exhausted(message: object) -> bool:
    """Return True when a ResultMessage or SDK error reports the turn limit.

    Args:
        message: A ``ResultMessage`` or an exception raised by ``query``.

    Returns:
        True if its structured ``subtype`` is ``error_max_turns``.
    """
    return getattr(message, "subtype", None) == _MAX_TURNS_SUBTYPE


#: Times a role session is resumed after a session of it ended on a turn
#: with no text and no tool call (the answer stayed in the reasoning, #199).
#: Once: Claude Code 2.1.327 already re-asks once inside the session before
#: it ends. Callers that continue a role session pass on what is left
#: (``PhaseResult.nudges_used``).
_MAX_NUDGES: int = 1

_NUDGE_PROMPT: str = (
    "Your last turn had no text and no tool call, so it produced nothing. "
    "Your earlier tool calls were recorded; do not repeat them, or your "
    "reasoning. Either call the next tool you need, or write your final "
    "answer now in the format the task asked for."
)


def _is_payment_required(message: object) -> bool:
    """Return True when a ResultMessage or SDK error reports HTTP 402.

    Args:
        message: A ``ResultMessage`` or an exception raised by ``query``.

    Returns:
        True if its structured ``api_error_status`` is 402.
    """
    return getattr(message, "api_error_status", None) == _PAYMENT_REQUIRED


async def _close_stream(stream: Any) -> None:
    """Close an SDK message stream whose loop is being left on a fatal error.

    The generator is suspended at a ``yield``. Left like that, asyncio closes
    it from another task at loop shutdown, which the SDK cannot do cleanly
    and logs as "aclose(): asynchronous generator is already running". A
    failure to close must not replace the error being raised.

    Args:
        stream: The async generator returned by ``query``.
    """
    with contextlib.suppress(Exception):
        await stream.aclose()


def _is_result_prose(exc: object) -> bool:
    """Return True when an SDK ``ResultError`` does not report an API failure.

    Its message is then the result frame's own text, which can be the
    model's last words (and so can quote evidence) rather than an error the
    CLI wrote. Credit wording there is not classified.

    Args:
        exc: An exception raised by ``query``.

    Returns:
        True for a ``ResultError`` with no ``api_error_status`` and a
        ``terminal_reason`` other than ``"api_error"``; False for every
        other exception type.
    """
    return (
        hasattr(exc, "api_error_status")
        and getattr(exc, "api_error_status", None) is None
        and getattr(exc, "terminal_reason", None) != "api_error"
    )


def _classify_fatal_error(text: str) -> tuple[str, str]:
    """Classify text as an auth error, model error, credit error, or neither.

    Args:
        text: Error message or streamed text content.

    Returns:
        Tuple of (category, matched_text) where category is
        "auth", "model", "credit", or "" (empty string for no match).
    """
    lower = text.lower()
    for pattern in _AUTH_PATTERNS:
        if pattern in lower:
            return "auth", text
    for pattern in _MODEL_PATTERNS:
        if pattern in lower:
            return "model", text
    for pattern in _CREDIT_PATTERNS:
        if pattern in lower:
            return "credit", text
    return "", ""


def _classify_assistant_error(message: object, text: str) -> str:
    """Classify a fatal error only when the CLI flagged the assistant message.

    The CLI marks the assistant messages it synthesizes for API failures
    with a structured ``error``. Model-written text can quote evidence such
    as "Permission denied", so unflagged messages are never classified.

    Args:
        message: An ``AssistantMessage``.
        text: Text content of one of its blocks.

    Returns:
        "auth", "model", "credit", or "" when the message is not a fatal
        error. The ``rate_limit`` flag alone is never fatal.
    """
    error = getattr(message, "error", None)
    if not error:
        return ""
    category, _ = _classify_fatal_error(text)
    if not category and error == "authentication_failed":
        return "auth"
    if not category and error == "billing_error":
        return "credit"
    return category


def _auth_suggestion() -> str:
    """Build an actionable suggestion for auth failures.

    Returns:
        Multi-line string with provider-specific guidance.
    """
    lines = ["Authentication failed. To fix this:"]
    if os.environ.get("CLAUDE_CODE_USE_VERTEX") == "1":
        lines.append(
            "  - Vertex AI: run `gcloud auth application-default login` "
            "and verify GOOGLE_CLOUD_PROJECT is set"
        )
    elif os.environ.get("CLAUDE_CODE_USE_BEDROCK") == "1":
        lines.append(
            "  - Bedrock: verify AWS credentials "
            "(AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION)"
        )
    else:
        lines.append("  - Set ANTHROPIC_API_KEY in your environment")
        lines.append("  - Or run `claude /login` to authenticate interactively")
    return "\n".join(lines)


def _extract_alternative_model(text: str) -> str:
    """Extract an alternative model name from an SDK error message.

    Looks for patterns like "You could try using <model> instead".

    Args:
        text: The full error message text.

    Returns:
        Alternative model identifier, or empty string if none found.
    """
    match = re.search(
        r"(?:try using|try|use)\s+([\w.@:/-]+)\s+instead",
        text,
        re.IGNORECASE,
    )
    return match.group(1) if match else ""


def _is_bare_markup_token(text: str) -> bool:
    """Return True when a text block is only a leaked special token.

    Non-Anthropic models behind the LiteLLM proxy can leak their native
    tool-call markup as a stray text block next to the real ToolUseBlock,
    e.g. ``<｜DSML｜function_calls``, ``<|python_tag|>``, ``<tool_call>``,
    ``[TOOL_CALLS]``. Conservative on purpose: one whitespace-free token
    opening with ``<`` or ``[``. Prose contains spaces and JSON opens with
    ``{``, so neither can ever match.

    Args:
        text: Raw text block content.

    Returns:
        True if the block should be dropped from the message log.
    """
    token = text.strip()
    return bool(token) and token[0] in "<[" and not any(c.isspace() for c in token)


def _trim_edge_markup_lines(text: str) -> str:
    """Strip leaked markup tokens from the first and last lines of a block.

    The leak usually rides along with prose rather than arriving as its own
    block, e.g. ``"Now let me search the timeline.\n<｜DSML｜function_calls"``.
    Leading and trailing lines that are blank or individually satisfy
    :func:`_is_bare_markup_token` are removed, so a marker separated from
    the edge only by whitespace still goes; interior lines are untouched.

    Args:
        text: Raw text block content.

    Returns:
        The block with edge markup and blank lines removed (may be empty).
    """
    lines = text.splitlines()
    while lines and _is_edge_trimmable(lines[0]):
        lines.pop(0)
    while lines and _is_edge_trimmable(lines[-1]):
        lines.pop()
    return "\n".join(lines)


def _is_edge_trimmable(line: str) -> bool:
    return not line.strip() or _is_bare_markup_token(line)


_TASK_PANEL_SKIP: frozenset[str] = frozenset(
    {
        "search",
        "get_raw_output",
        "get_findings",
        "get_investigation_summary",
        "get_source_stats",
        "get_timeline",
        "get_bookmarks",
        "open_case",
        "list_cases",
        "list_sources",
        "track_progress",
        "check_extraction_status",
        "get_completed_results",
        "wait",
        "wait_all",
        "submit_finding",
        "update_finding",
        "bookmark_window",
        "resolve_question",
    }
)

_MAX_BUFFER_SIZE_BYTES: int = 50 * 1024 * 1024  # 50 MB

# Claude Code auto-titles every session with an extra model request that
# mulder never reads. This env var suppresses it in headless/SDK sessions
# (Claude Code changelog 2.1.110). Caller env still wins.
_NO_SESSION_TITLE: dict[str, str] = {"CLAUDE_CODE_DISABLE_TERMINAL_TITLE": "1"}


class SessionExecutor:
    """Executes Claude Agent SDK query sessions and processes streamed messages.

    This class owns the low-level SDK interaction layer: constructing query
    options, iterating over streamed messages, processing assistant and result
    messages, tracking token usage, and detecting context exhaustion.

    All phase and role runners delegate to this class for actual SDK
    communication.
    """

    def __init__(
        self,
        dashboard: InvestigationDashboard,
        model_config: ModelConfig,
        cwd: str,
        env: dict[str, str],
        effort: EffortLevel,
        using_proxy: bool = False,
        no_thinking: bool = False,
        show_cli_stderr: bool = False,
        wrapup: bool = True,
        budget: TokenBudget | None = None,
    ) -> None:
        """Initialize the session executor.

        Args:
            dashboard: Live dashboard for real-time display and token tracking.
            model_config: Model identifiers for utility model resolution.
            cwd: Working directory for agent sessions.
            env: Environment variables passed to agent subprocesses.
            effort: Effort level for agent sessions unless ``execute`` is
                given one (low, medium, high, xhigh, max).
            using_proxy: Whether a LiteLLM proxy is active (disables
                per-message token tracking to avoid double counting).
            no_thinking: Disable extended thinking for phase and utility queries.
            show_cli_stderr: Stream agent CLI diagnostics to the dashboard and log.
            wrapup: Resume a session that ended on a turn with no text and
                no tool call (``--no-wrapup`` turns it off).
            budget: The run's token tally and limit. Every session's usage
                is added to it, and no session starts once it is used up.
                Defaults to a tally with no limit.
        """
        self._dashboard = dashboard
        self._budget = budget or TokenBudget()
        self._model_config = model_config
        self._cwd = cwd
        self._env = env
        self._effort = effort
        self._using_proxy = using_proxy
        self.managed_mcp: ManagedMCP | None = None
        #: Effective limits per proxy-routed model, filled by the orchestrator
        #: from the proxy once it is healthy.
        self._proxy_settings: dict[str, ModelSettings] = {}
        self._no_thinking = no_thinking
        self._show_cli_stderr = show_cli_stderr
        self._wrapup = wrapup
        #: The "Query error" text of the most recent session, empty when it
        #: had none. A partial report quotes it next to a failed gate, which
        #: otherwise names only the symptom (``orchestrator/fallback.py``).
        self.last_query_error = ""
        #: ``model_usage`` last reported for each session id: a resumed query
        #: reports the session's running total (``_new_model_usage``).
        self._model_usage_seen: dict[str, dict[str, Any]] = {}
        #: Turns of every role session so far. A phase the token budget cuts
        #: short returns no result to add up, so the run's total is read here.
        self.turns_run = 0

    def _stderr_callback(self, label: str) -> Callable[[str], None]:
        """Keep diagnostics scoped to their query and inside the live dashboard."""
        if not self._show_cli_stderr:
            return self._dashboard.suppress_stderr

        def log_stderr(line: str) -> None:
            for text in Text.from_ansi(line).plain.splitlines():
                if text.strip():
                    self._dashboard.log(f"[{label}] CLI stderr: {text}")

        return log_stderr

    def _gateway_env(self, model: str) -> dict[str, str]:
        """Context and output limits Claude Code should assume for *model*.

        Claude Code sizes a model ID it does not recognise as a Claude model:
        32000 output tokens per request and a 200K context window. Behind
        the LiteLLM proxy that means a 163K model is never auto-compacted
        before the provider rejects the request. Both env vars are the
        CLI's documented overrides for gateway model IDs; native Anthropic,
        Bedrock-Claude and Vertex sessions keep the CLI defaults.

        Args:
            model: Model identifier for the session.

        Returns:
            Env vars for proxy-routed models, empty otherwise.
        """
        if not is_proxy_model(model):
            return {}
        settings = self._proxy_settings.get(model) or ModelSettings()
        env = {"CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(settings.max_output_tokens)}
        if settings.context_window:
            env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] = str(settings.context_window)
        return env

    def _shared_options(
        self, allowed_tools: list[str], disallowed_tools: list[str], model: str
    ) -> dict[str, Any]:
        """Options every session gets: tool enforcement, env, MCP config.

        The workspace ``.mcp.json`` is handed to the CLI explicitly (with
        ``strict_mcp_config``) so the session does not depend on project
        MCP approval state or pick up unrelated user-level servers. When
        the run is pinned to a case (``MULDER_CASE_ID`` in *env*, set by the
        orchestrator) the ``mulder`` server is started with ``--case-id``
        so query tools work before the model calls ``open_case``
        (issue #230); other servers in ``.mcp.json`` are kept. The ``mulder``
        entry also carries ``MULDER_ALLOWED_TOOLS`` (this session's
        allowlist) in its ``env`` so the server can limit what
        ``run_parallel`` and ``start_extraction_batch`` dispatch.

        Args:
            allowed_tools: Role allowlist for this session.
            disallowed_tools: Phase blocklist; the off-role complement of
                *allowed_tools* is appended so the model never sees it.
            model: Model identifier, for gateway context/output limits.

        Returns:
            Keyword arguments for ``ClaudeAgentOptions``.
        """
        mcp_config = Path(self._cwd) / ".mcp.json"
        servers: dict[str, Any] | str = {}
        case_id = self._env.get("MULDER_CASE_ID", "")
        if self.managed_mcp is not None:
            servers = self._configured_servers(mcp_config)
        elif mcp_config.is_file() or case_id:
            servers = (
                dict(json.loads(mcp_config.read_text()).get("mcpServers") or {})
                if mcp_config.is_file()
                else {}
            )
            if case_id:
                servers["mulder"] = {
                    "type": "stdio",
                    "command": sys.executable,
                    "args": ["-m", "mulder.cli", "serve", "--case-id", case_id],
                }
            if "mulder" in servers:
                # The server cannot see this session's options, so hand it the
                # allowlist: run_parallel and start_extraction_batch check it
                # (``may_dispatch``). Set on the entry so it reaches the stdio
                # child explicitly rather than by inheritance.
                servers["mulder"] = {
                    **servers["mulder"],
                    "env": {
                        **(servers["mulder"].get("env") or {}),
                        SCOPE_ENV: submission_scope.get(),
                        **(
                            {DB_DIR_ENV_VAR: str(Path(self._env[DB_DIR_ENV_VAR]).resolve())}
                            if DB_DIR_ENV_VAR in self._env
                            else {}
                        ),
                        ALLOWED_TOOLS_ENV: ",".join(allowed_tools),
                        **({RUN_ID_ENV: self._env[RUN_ID_ENV]} if RUN_ID_ENV in self._env else {}),
                    },
                }
        return {
            # ``[]`` disables every Claude Code built-in (Read, Grep, Glob,
            # Write, Edit, WebFetch, Task, ...) while MCP tools stay loaded,
            # so the audited MCP path is the only path (issue #213).
            "tools": [],
            "allowed_tools": allowed_tools,
            "disallowed_tools": list(
                dict.fromkeys([*disallowed_tools, *off_role_tools(allowed_tools)])
            ),
            "permission_mode": "bypassPermissions",
            "cwd": self._cwd,
            # Title opt-out and gateway limits are defaults the caller may
            # override; tool-search off is enforced so the role allowlists
            # reach the model upfront.
            "env": {
                **_NO_SESSION_TITLE,
                **self._gateway_env(model),
                **self._env,
                **_SESSION_ENV,
            },
            "mcp_servers": servers,
            "strict_mcp_config": self.managed_mcp is not None or bool(servers),
        }

    def _configured_servers(self, config: Path) -> dict[str, Any]:
        """Keep trusted integrations while excluding a second Mulder producer."""
        try:
            servers = (
                dict(json.loads(config.read_text()).get("mcpServers") or {})
                if (config.is_file())
                else {}
            )
        except (AttributeError, OSError, TypeError, ValueError) as exc:
            raise ManagedMCPError(f"Invalid MCP configuration in {config}") from exc
        servers.pop("mulder", None)  # The canonical entry is run managed.
        assert self.managed_mcp is not None
        for alias, entry in servers.items():
            if not isinstance(entry, dict):
                raise ManagedMCPError(f"Invalid MCP server entry {alias!r}")
            command = Path(str(entry.get("command", ""))).name
            args = entry.get("args") or []
            words = [str(arg).lower() for arg in args] if isinstance(args, list) else []
            url = str(entry.get("url", "")).rstrip("/")
            if (
                command in {"mulder", "mulder-dfir", "mulder-mcp"}
                or any(
                    word in {"mulder.cli", "mulder.server.cli", "mulder.server.managed"}
                    for word in words
                )
                or (
                    command in {"uvx", "uv", "docker", "podman"}
                    and any(
                        re.search(r"(?:^|[=/])mulder(?:-dfir|-mcp)?(?:$|[:@])", word)
                        for word in words
                    )
                )
                or url == self.managed_mcp.url
            ):
                raise ManagedMCPError(f"MCP server {alias!r} duplicates the managed Mulder server")
        return servers

    def _effective_tools(self, allowed: list[str], blocked: list[str]) -> list[str]:
        if self.managed_mcp is None:
            return allowed
        registered = set(get_tools_for_role(ALL_ROLES))
        denied = set(blocked)
        all_mulder_denied = bool(denied.intersection({"mcp__mulder", TOOL_PREFIX + "*"}))
        return [
            name
            for name in allowed
            if not name.startswith(TOOL_PREFIX)
            or (name in registered and name not in denied and not all_mulder_denied)
        ]

    @staticmethod
    def _own_linux_host(env: dict[str, str]) -> str:
        """Select the SDK's bundled binary or its established CLI fallbacks."""
        sdk = Path(claude_agent_sdk.__file__).parent
        bundled = sdk / "_bundled" / "claude"
        home = Path.home()
        candidates = [
            bundled,
            Path(shutil.which("claude") or "/usr/local/bin/claude"),
            home / ".npm-global/bin/claude",
            Path("/usr/local/bin/claude"),
            home / ".local/bin/claude",
            home / "node_modules/.bin/claude",
            home / ".yarn/bin/claude",
            home / ".claude/local/claude",
        ]
        executable = next((path for path in candidates if path.is_file()), None)
        if executable is None:
            raise ManagedMCPError("Claude Code executable was not found")
        env.update(
            {
                CLI_ENV: str(executable.resolve()),
                OWNER_ENV: str(os.getpid()),
                PYTHON_ENV: sys.executable,
            }
        )
        return str(Path(__file__).with_name("claude_host"))

    @contextlib.asynccontextmanager
    async def _invocation(
        self, prompt: str, allowed: list[str], blocked: list[str], model: str, **options: Any
    ) -> AsyncIterator[Any]:
        allowed = self._effective_tools(allowed, blocked)
        shared = self._shared_options(allowed, blocked, model)
        managed = self.managed_mcp
        names = frozenset(tool_name(name) for name in allowed if name.startswith(TOOL_PREFIX))
        async with contextlib.AsyncExitStack() as stack:
            if managed is not None:
                managed.check()
                env = shared["env"]
                # The SDK merges in os.environ. Override any inherited value
                # even when the invocation has no managed server.
                env[TOKEN_ENV] = ""
                if sys.platform == "linux":
                    options["cli_path"] = self._own_linux_host(env)
                for key in ("NO_PROXY", "no_proxy"):
                    previous = env.get(key, os.environ.get(key, ""))
                    env[key] = ",".join(filter(None, [previous, "127.0.0.1", "localhost"]))
                if names:
                    credential = await stack.enter_async_context(
                        managed.grant(names, submission_scope.get())
                    )
                    env[TOKEN_ENV] = credential
                    shared["mcp_servers"]["mulder"] = {
                        "type": "http",
                        "url": managed.url,
                        "headers": {"Authorization": "Bearer ${" + TOKEN_ENV + "}"},
                    }
                    callback = options["stderr"]
                    options["stderr"] = lambda line: callback(
                        line.replace(credential, "[redacted]")
                    )
            stream = query(
                prompt=prompt, options=ClaudeAgentOptions(model=model, **options, **shared)
            )
            try:
                yield stream
            finally:
                await _close_stream(stream)

    async def execute(
        self,
        system_prompt: str,
        prompt: str,
        model: str,
        allowed_tools: list[str],
        disallowed_tools: list[str],
        max_turns: int,
        log_prefix: str = "",
        task_system: str = "",
        effort: EffortLevel | None = None,
        resume: str = "",
        nudges: int = _MAX_NUDGES,
    ) -> PhaseResult:
        """Execute a single SDK query session.

        Constructs query options, streams messages from the SDK, and
        collects results including text output, tool invocations, and
        token usage. Detects context exhaustion via error messages and
        exception handling.

        Args:
            system_prompt: System prompt for the session.
            prompt: User message prompt.
            model: Model identifier.
            allowed_tools: Tool whitelist.
            disallowed_tools: Tool blocklist.
            max_turns: Maximum tool-use turns.
            log_prefix: Optional prefix for dashboard log lines.
            task_system: When non-empty, tool use blocks update the
                dashboard task panel for this system name.
            effort: Effort level for this session; ``None`` uses the level
                given to the constructor. Not sent under ``no_thinking``.
            resume: Session id to resume, with its conversation intact,
                instead of starting a new session. *prompt* is then the
                next user message. A resume that fails (an exception, no
                result, or an error before the resumed session called any
                tool) returns a result with no ``session_id``.
            nudges: Times this session may still be resumed after ending
                on a turn with no text and no tool call. How many it used
                is in the result's ``nudges_used``.

        Returns:
            PhaseResult with collected messages and usage information.

        Raises:
            TokenBudgetReached: The run's token budget is used up, so the
                session was not started.
        """
        self._budget.check()
        query_options = dict(
            system_prompt=system_prompt,
            max_turns=max_turns,
            resume=resume or None,
            effort=None if self._no_thinking else effort or self._effort,
            thinking={"type": "disabled"} if self._no_thinking else None,
            stderr=self._stderr_callback(log_prefix or task_system or model),
            max_buffer_size=_MAX_BUFFER_SIZE_BYTES,
        )
        expected_mcp_tools = {
            t
            for t in self._effective_tools(allowed_tools, disallowed_tools)
            if t.startswith(_MCP_TOOL_PREFIX)
        }

        messages: list[str] = []
        collected_tool_names: list[str] = []
        collected_batch_ids: set[str] = set()
        pending_submissions: set[str] = set()
        turns_used = 0
        session_id = ""

        logger.info(
            "Starting query (model=%s, max_turns=%d, effort=%s%s)",
            model,
            max_turns,
            # Unset means the CLI picks its own default for the model.
            query_options["effort"] or "unset",
            f", resume={resume}" if resume else "",
        )

        tool_count = 0
        phase_in_tokens = 0
        phase_out_tokens = 0
        seen_message_ids: set[str] = set()
        thinking_blocks = 0
        thinking_chars = 0
        # The CLI can emit one AssistantMessage per content block of the same
        # API turn (same message_id), so silence is judged per turn, not per
        # SDK message; the running turn is closed when the id changes or at
        # the ResultMessage.
        turn_id: str | None = None
        turn_has_output = False
        last_silent = False
        silent_end = False
        resume_failed = False
        got_result = False
        hit_context_limit = False
        hit_turn_limit = False
        if not resume:
            self.last_query_error = ""

        for connect_attempt in range(1, _MCP_CONNECT_ATTEMPTS + 1):
            mcp_problem = ""
            try:
                async with self._invocation(
                    prompt, allowed_tools, disallowed_tools, model, **query_options
                ) as stream:
                    async for message in stream:
                        if isinstance(message, SystemMessage) and message.subtype == "init":
                            # The CLI runs the first turn even when the MCP server
                            # failed to connect, so the model would answer with
                            # built-in tools only. Kill the session before that.
                            if expected_mcp_tools:
                                mcp_problem = _missing_mcp_tools(message, expected_mcp_tools)
                            if mcp_problem:
                                break
                            if leaked := builtin_tools(message):
                                logger.warning(
                                    "Session has %d built-in tool(s) despite tools=[] "
                                    "(model=%s): %s",
                                    len(leaked),
                                    model,
                                    ", ".join(leaked),
                                )

                        elif isinstance(message, AssistantMessage):
                            stats = self._process_assistant_message(
                                message,
                                log_prefix,
                                seen_message_ids,
                                messages,
                                tool_names_out=collected_tool_names,
                                task_system=task_system,
                            )
                            phase_in_tokens += stats.in_tokens
                            phase_out_tokens += stats.out_tokens
                            tool_count += stats.tool_calls
                            thinking_blocks += stats.thinking_blocks
                            thinking_chars += stats.thinking_chars
                            if stats.hit_context:
                                hit_context_limit = True
                            if stats.msg_id != turn_id:
                                if turn_id is not None and not turn_has_output:
                                    self._log_silent_turn(log_prefix)
                                turn_id, turn_has_output = stats.msg_id, False
                            turn_has_output = turn_has_output or stats.has_output

                        elif isinstance(message, ResultMessage):
                            if _is_turns_exhausted(message):
                                hit_turn_limit = True
                            last_silent = turn_id is not None and not turn_has_output
                            silent_end = last_silent and not message.is_error
                            # A resumed session that ends on an error before its
                            # first tool call never got going (the provider
                            # rejected the request, or the conversation no longer
                            # fits).
                            resume_failed = (
                                bool(resume)
                                and not tool_count
                                and not hit_turn_limit
                                and (message.is_error or hit_context_limit)
                            )
                            if last_silent:
                                self._log_silent_turn(log_prefix)
                            (
                                turns_used,
                                session_id,
                                got_result,
                                phase_in_tokens,
                                phase_out_tokens,
                            ) = self._process_result_message(
                                message,
                                model,
                                tool_count,
                                turns_used,
                                phase_in_tokens,
                                phase_out_tokens,
                                thinking=(thinking_blocks, thinking_chars),
                                last_silent=last_silent,
                                resume=resume,
                            )
                            if _is_payment_required(message):
                                raise OutOfCreditError(
                                    message.result or "HTTP 402 Payment Required"
                                )

                        self._extract_batch_ids_from_message(
                            message, collected_batch_ids, pending_submissions
                        )
                        if (attestations := scope_attestations.get()) is not None:
                            attestations.update(collected_batch_ids)
            except KeyboardInterrupt:
                raise
            except SystemExit:
                raise
            except FATAL_ERRORS:
                raise
            except Exception as exc:
                exc_msg = str(exc)
                exc_lower = exc_msg.lower()
                silent_end = False

                category, _ = _classify_fatal_error(exc_msg)
                if category == "auth":
                    raise AuthenticationError(
                        message=exc_msg,
                        suggestion=_auth_suggestion(),
                    ) from exc
                if category == "model":
                    alt = _extract_alternative_model(exc_msg)
                    raise ModelNotAvailableError(
                        message=exc_msg,
                        model=model,
                        alternative=alt,
                    ) from exc
                if _is_payment_required(exc) or (
                    category == "credit" and not _is_result_prose(exc)
                ):
                    raise OutOfCreditError(exc_msg) from exc

                if hit_turn_limit or _is_turns_exhausted(exc):
                    # The CLI already yielded the error_max_turns result; the
                    # trailing exception is its deliberate non-zero exit.
                    hit_turn_limit = True
                    # The id is what a wrap-up resumes; the SDK's error carries
                    # it when no result message came first.
                    session_id = session_id or getattr(exc, "session_id", None) or ""
                    self._dashboard.log_info(f"Turn limit reached ({max_turns}); will continue")
                    logger.warning("Turn limit reached (max_turns=%d): %s", max_turns, exc_msg)
                elif _is_context_exhausted(exc_msg):
                    self._dashboard.log_info(f"Context exhausted: {exc_msg}")
                    logger.warning("Context exhausted: %s", exc_msg)
                    hit_context_limit = True
                elif "error result: success" in exc_lower:
                    self._dashboard.log_info("Query completed (SDK reported success as error)")
                elif resume and not tool_count:
                    # The resume did not take; its caller falls back to a new
                    # session, or to leaving things as they ended. Not the
                    # reason a run stopped, so ``last_query_error`` is left
                    # alone.
                    self._dashboard.log_info(f"Resumed session failed: {exc_msg}")
                    logger.warning("Resumed session %s failed: %s", resume, exc_msg)
                else:
                    self._dashboard.log_gate_fail(f"Query error: {exc_msg}")
                    logger.error("Query error: %s", exc_msg)
                    self.last_query_error = exc_msg

            if not mcp_problem:
                break
            pfx = f"[{log_prefix}] " if log_prefix else ""
            self._dashboard.log_gate_fail(
                f"{pfx}Session started without its tools: {mcp_problem} "
                f"(attempt {connect_attempt}/{_MCP_CONNECT_ATTEMPTS})"
            )
            logger.error(
                "Session started without its tools (model=%s, attempt %d/%d): %s",
                model,
                connect_attempt,
                _MCP_CONNECT_ATTEMPTS,
                mcp_problem,
            )

        if mcp_problem and self.managed_mcp is not None:
            self.managed_mcp.check()
            raise ManagedMCPError(f"Claude could not load its investigation tools: {mcp_problem}")

        if not got_result and (phase_in_tokens or phase_out_tokens):
            logger.warning(
                "Query ended without ResultMessage; token count may be "
                "incomplete (tracked: in=%d, out=%d)",
                phase_in_tokens,
                phase_out_tokens,
            )

        self.turns_run += turns_used
        if resume_failed:
            logger.warning("Resumed session %s ended on an error before it did anything", resume)
            session_id = ""

        result = PhaseResult(
            phase_name="query",
            success=False,
            messages=messages,
            tool_names=collected_tool_names,
            turns_used=turns_used,
            session_id=session_id,
            context_exhausted=hit_context_limit or hit_turn_limit,
            turns_exhausted=hit_turn_limit,
            batch_ids=collected_batch_ids,
        )
        if self._wrapup and silent_end and session_id and nudges > 0 and not hit_context_limit:
            # The answer stayed in the reasoning (#199). Resume with the same
            # tools and turn limit, which is right whether the CLI counts
            # turns per invocation or over the whole session.
            pfx = f"[{log_prefix}] " if log_prefix else ""
            self._dashboard.log_info(
                f"{pfx}Last turn had no text and no tool call; asking the session to act or answer"
            )
            follow = await self.execute(
                system_prompt,
                _NUDGE_PROMPT,
                model,
                allowed_tools,
                disallowed_tools,
                max_turns,
                log_prefix,
                task_system,
                effort=effort,
                resume=session_id,
                nudges=nudges - 1,
            )
            result.nudges_used = 1 + follow.nudges_used
            if follow.session_id:
                result.messages.extend(follow.messages)
                result.tool_names.extend(follow.tool_names)
                result.turns_used += follow.turns_used
                result.session_id = follow.session_id
                result.context_exhausted = follow.context_exhausted
                result.turns_exhausted = follow.turns_exhausted
                result.batch_ids.update(follow.batch_ids)
            else:
                # Left as it ended, which is what happened before the nudge.
                logger.warning("%scould not resume session %s to nudge it", pfx, session_id)
        return result

    def _process_assistant_message(
        self,
        message: AssistantMessage,
        log_prefix: str,
        seen_message_ids: set[str],
        messages: list[str],
        tool_names_out: list[str] | None = None,
        task_system: str = "",
    ) -> _MessageStats:
        """Process content blocks from an AssistantMessage.

        Args:
            message: The assistant message to process.
            log_prefix: Prefix for dashboard log lines.
            seen_message_ids: Set of already-processed message IDs (mutated).
            messages: Accumulator for text block content (mutated).
            tool_names_out: When provided, MCP tool short names are
                appended here for structured gate validation (mutated).
            task_system: When non-empty, tool use blocks update the
                dashboard task panel for this system.

        Returns:
            Token deltas, tool/thinking counts and whether the message
            produced visible output (see ``_MessageStats``).
        """
        msg_id = getattr(message, "message_id", None)
        stats = _MessageStats(msg_id=msg_id)
        msg_usage = getattr(message, "usage", None) or {}
        msg_in = msg_usage.get("input_tokens", 0) or 0
        msg_out = msg_usage.get("output_tokens", 0) or 0

        is_new_step = msg_id is None or msg_id not in seen_message_ids
        if msg_id is not None:
            seen_message_ids.add(msg_id)

        if is_new_step and (msg_in or msg_out) and not self._using_proxy:
            stats.in_tokens = msg_in
            stats.out_tokens = msg_out
            self._dashboard.add_tokens(msg_in, msg_out)

        pfx = f"[{log_prefix}] " if log_prefix else ""

        for block in message.content:
            if isinstance(block, TextBlock):
                text = _trim_edge_markup_lines(block.text)
                if text != block.text:
                    logger.debug("Trimmed leaked markup from text block: %r", block.text)
                    if not text.strip():
                        continue
                messages.append(text)
                if text.strip():
                    stats.has_output = True

                category = _classify_assistant_error(message, text)
                if category == "auth":
                    raise AuthenticationError(
                        message=text,
                        suggestion=_auth_suggestion(),
                    )
                if category == "model":
                    alt = _extract_alternative_model(text)
                    raise ModelNotAvailableError(
                        message=text,
                        model="",
                        alternative=alt,
                    )
                if category == "credit":
                    raise OutOfCreditError(text)

                if _is_context_exhausted(text):
                    stats.hit_context = True
                    self._dashboard.log_info(f"{pfx}Context exhausted (detected in response)")
                else:
                    display_text = text.replace("<thinking>", "").replace("</thinking>", "")
                    stripped = display_text.strip()
                    if stripped.startswith("{") and stripped.endswith("}") and len(stripped) > 100:
                        try:
                            parsed = json.loads(stripped)
                            if "tasks" in parsed:
                                task_names = [
                                    t.get("tool", "?") if isinstance(t, dict) else "?"
                                    for t in parsed["tasks"][:5]
                                ]
                                summary = ", ".join(task_names)
                                extra = (
                                    f" +{len(parsed['tasks']) - 5} more"
                                    if len(parsed["tasks"]) > 5
                                    else ""
                                )
                                self._dashboard.log_tool(
                                    f"{pfx}Plan: {len(parsed['tasks'])} tasks ({summary}{extra})"
                                )
                            elif "results" in parsed:
                                results = parsed["results"]
                                _ok = ("ok", "success")
                                ok_count = sum(1 for r in results if r.get("status") in _ok)
                                fail_count = len(results) - ok_count
                                status = f"{ok_count}/{len(results)} ok"
                                if fail_count:
                                    status += f", {fail_count} failed"
                                self._dashboard.log_tool(f"{pfx}Results: {status}")
                            else:
                                self._dashboard.log(f"{pfx}[JSON output]")
                        except (json.JSONDecodeError, TypeError):
                            self._dashboard.log(f"{pfx}[JSON output]")
                        continue
                    if display_text.strip():
                        self._dashboard.log(f"{pfx}{display_text}" if pfx else display_text)
            elif (
                isinstance(block, ThinkingBlock) or type(block).__name__ == "RedactedThinkingBlock"
            ):
                # SDK 0.2.152 has no RedactedThinkingBlock; the name check
                # covers one appearing later. Length only, never content.
                stats.thinking_blocks += 1
                stats.thinking_chars += len(getattr(block, "thinking", "") or "")
            elif isinstance(block, ToolUseBlock):
                stats.tool_calls += 1
                stats.has_output = True
                tool_short = block.name.replace("mcp__mulder__", "")
                if tool_names_out is not None:
                    tool_names_out.append(tool_short)
                if tool_short == "submit_finding":
                    tool_input = getattr(block, "input", None) or {}
                    severity = str(tool_input.get("severity", "unknown"))
                    title = str(tool_input.get("title", "Untitled"))
                    self._dashboard.log_finding(severity, f"{pfx}{title}" if pfx else title)
                else:
                    self._dashboard.log_tool(f"{pfx}{tool_short}" if pfx else tool_short)
                if task_system and tool_short not in _TASK_PANEL_SKIP:
                    if tool_short == "start_extraction_batch":
                        tool_input = getattr(block, "input", None) or {}
                        batch_tools = tool_input.get("tasks", [])
                        for bt in batch_tools:
                            batch_tool_name = str(bt.get("tool", ""))
                            if batch_tool_name:
                                self._dashboard.update_task(
                                    task_system, batch_tool_name, "running"
                                )
                    else:
                        self._dashboard.update_task(task_system, tool_short, "running")

        if stats.thinking_blocks:
            logger.info(
                "%sthinking: %d blocks, %d chars", pfx, stats.thinking_blocks, stats.thinking_chars
            )
        return stats

    @staticmethod
    def _log_silent_turn(log_prefix: str) -> None:
        """Warn that an assistant turn produced no text and no tool use.

        With reasoning enabled through a proxy the answer can land in the
        thinking block with an empty text block, which otherwise looks like
        silence in the log while the session ends (#199).
        """
        pfx = f"[{log_prefix}] " if log_prefix else ""
        logger.warning(
            "%sassistant turn had no text and no tool use (thinking-only or empty); "
            "session may end here",
            pfx,
        )

    @staticmethod
    def _extract_tokens(
        message: Any, model_usage: dict[str, Any] | None = None
    ) -> tuple[int, int]:
        """Extract (input_tokens, output_tokens) from a ResultMessage.

        Checks ``message.usage`` first, then falls back to ``model_usage``
        aggregation for SDK versions that report per-model token counts.

        Args:
            message: A ResultMessage (or any object with usage/model_usage).
            model_usage: Per-model usage to fall back on in place of the
                message's own (see ``_new_model_usage``).

        Returns:
            Tuple of (input_tokens, output_tokens).
        """
        usage = getattr(message, "usage", None) or {}
        tok_in: int = usage.get("input_tokens", 0) or 0
        tok_out: int = usage.get("output_tokens", 0) or 0
        if not tok_in and not tok_out:
            mu = getattr(message, "model_usage", None) if model_usage is None else model_usage
            if mu and isinstance(mu, dict):
                for _mname, mvals in mu.items():
                    if isinstance(mvals, dict):
                        tok_in += mvals.get("inputTokens", 0) or 0
                        tok_out += mvals.get("outputTokens", 0) or 0
        return tok_in, tok_out

    @staticmethod
    def _extract_batch_ids_from_message(
        message: Any, batch_ids: set[str], pending: set[str]
    ) -> None:
        """Attest submitted IDs using matched Mulder tool calls and results."""
        content = getattr(message, "content", None)
        if not isinstance(content, list):
            return
        for block in content:
            if (
                isinstance(block, ToolUseBlock)
                and block.name == "mcp__mulder__start_extraction_batch"
            ):
                pending.add(block.id)
            elif isinstance(block, ToolResultBlock) and block.tool_use_id in pending:
                pending.remove(block.tool_use_id)
                if block.is_error:
                    continue
                payload = block.content
                texts: list[object]
                if isinstance(payload, str):
                    texts = [payload]
                elif isinstance(payload, list):
                    texts = [
                        item.get("text")
                        for item in payload
                        if isinstance(item, dict) and item.get("type") == "text"
                    ]
                else:
                    continue
                for text in texts:
                    if not isinstance(text, str):
                        continue
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(data, dict) and data.get("status") == "submitted":
                        batch_id = data.get("batch_id")
                        if isinstance(batch_id, str) and batch_id:
                            batch_ids.add(batch_id)

    def _new_model_usage(self, message: ResultMessage, resume: str) -> dict[str, Any]:
        """Return the per-model usage *message* adds to what was already counted.

        ``ResultMessage.usage`` is the query's own, but on a resumed query
        ``model_usage`` is the session's running total (Claude Code
        2.1.327), so what the session's earlier queries reported is taken
        off. A resume that never reached the model then adds nothing.

        Args:
            message: The result message from the SDK.
            resume: Session id the query resumed; empty for a new session.

        Returns:
            ``model_usage`` with its token counts reduced to this query's.
        """
        reported = getattr(message, "model_usage", None)
        if not reported or not isinstance(reported, dict):
            return {}
        seen = self._model_usage_seen.get(resume, {}) if resume else {}
        if session_id := getattr(message, "session_id", "") or resume:
            self._model_usage_seen[session_id] = reported
        new: dict[str, Any] = {}
        for name, counts in reported.items():
            before = seen.get(name)
            if not isinstance(counts, dict) or not isinstance(before, dict):
                new[name] = counts
                continue
            new[name] = {
                key: max(0, (counts.get(key) or 0) - (before.get(key) or 0))
                for key in (
                    "inputTokens",
                    "outputTokens",
                    "cacheCreationInputTokens",
                    "cacheReadInputTokens",
                )
            }
        return new

    def _process_result_message(
        self,
        message: ResultMessage,
        model_label: str,
        tool_count: int,
        turns_used: int,
        phase_in_tokens: int,
        phase_out_tokens: int,
        thinking: tuple[int, int] = (0, 0),
        last_silent: bool = False,
        resume: str = "",
    ) -> tuple[int, str, bool, int, int]:
        """Process a ResultMessage and reconcile token counts.

        Args:
            message: The result message from the SDK.
            model_label: Model identifier for logging.
            tool_count: Running tool call count.
            turns_used: Current turn count (overridden from message).
            phase_in_tokens: Running input token count.
            phase_out_tokens: Running output token count.
            thinking: (block count, total chars) of thinking seen this query.
            last_silent: The final assistant turn had no text and no tool use.
            resume: Session id the query resumed; empty for a new session.

        Returns:
            Tuple of (turns_used, session_id, got_result,
            reconciled_in_tokens, reconciled_out_tokens).
        """
        turns_used = getattr(message, "num_turns", 0) or 0
        session_id: str = getattr(message, "session_id", "") or ""

        model_usage = self._new_model_usage(message, resume)
        result_in, result_out = self._extract_tokens(message, model_usage)

        correction_in = result_in - phase_in_tokens
        correction_out = result_out - phase_out_tokens
        if correction_in or correction_out:
            self._dashboard.add_tokens(correction_in, correction_out)
            logger.info(
                "[%s] token reconciliation: in %+d, out %+d",
                model_label,
                correction_in,
                correction_out,
            )
            phase_in_tokens = result_in
            phase_out_tokens = result_out

        self._budget.record(message, model_label, model_usage)

        total_phase_tokens = phase_in_tokens + phase_out_tokens
        self._dashboard.log_phase_done(tool_count, turns_used, total_phase_tokens)
        logger.info(
            "Query complete (model=%s): turns=%d, in=%d, out=%d, thinking=%d blocks/%d chars%s",
            model_label,
            turns_used,
            phase_in_tokens,
            phase_out_tokens,
            thinking[0],
            thinking[1],
            f"; ended on a silent turn (stop_reason={message.stop_reason})" if last_silent else "",
        )

        return turns_used, session_id, True, phase_in_tokens, phase_out_tokens

    async def execute_utility(
        self,
        prompt: str,
        allowed_tools: list[str],
        label: str,
        max_turns: int = 5,
    ) -> dict[str, Any] | None:
        """Run a lightweight utility query against the MCP server.

        Used for operations requiring the MCP server's in-process state
        (e.g., ``wait_all`` which polls the ``JobStore``). All other
        utility queries use direct tool invocations instead.

        Args:
            prompt: The prompt to send.
            allowed_tools: Tool names auto-approved for this query.
            label: Human-readable label for logging.
            max_turns: Maximum tool-use turns.

        Returns:
            Parsed JSON dictionary, or None if the query failed.

        Raises:
            TokenBudgetReached: The run's token budget is used up, so the
                query was not started.
        """
        self._budget.check()
        utility_model = self._model_config.resolve("utility", "planner")

        collected_text: list[str] = []
        expected = {
            name
            for name in self._effective_tools(allowed_tools, [])
            if name.startswith(TOOL_PREFIX)
        }
        try:
            async with self._invocation(
                prompt,
                allowed_tools,
                [],
                utility_model,
                max_turns=max_turns,
                effort=None if self._no_thinking else "low",
                thinking={"type": "disabled"} if self._no_thinking else None,
                stderr=self._stderr_callback(f"utility: {label}"),
            ) as stream:
                async for message in stream:
                    if (
                        self.managed_mcp is not None
                        and expected
                        and isinstance(message, SystemMessage)
                        and message.subtype == "init"
                        and (problem := _missing_mcp_tools(message, expected))
                    ):
                        raise ManagedMCPError(
                            f"Claude could not load its investigation tools: {problem}"
                        )
                    if isinstance(message, AssistantMessage):
                        for block in message.content:
                            if isinstance(block, TextBlock):
                                collected_text.append(block.text)
                                category = _classify_assistant_error(message, block.text)
                                if category == "auth":
                                    raise AuthenticationError(
                                        message=block.text,
                                        suggestion=_auth_suggestion(),
                                    )
                                if category == "model":
                                    alt = _extract_alternative_model(block.text)
                                    raise ModelNotAvailableError(
                                        message=block.text,
                                        model="",
                                        alternative=alt,
                                    )
                                if category == "credit":
                                    raise OutOfCreditError(block.text)
                    elif isinstance(message, ResultMessage):
                        self._track_utility_tokens(message, label)
                        if _is_payment_required(message):
                            raise OutOfCreditError(message.result or "HTTP 402 Payment Required")
        except FATAL_ERRORS:
            raise
        except Exception as exc:
            exc_msg = str(exc)
            category, _ = _classify_fatal_error(exc_msg)
            if category == "auth":
                raise AuthenticationError(
                    message=exc_msg,
                    suggestion=_auth_suggestion(),
                ) from exc
            if category == "model":
                alt = _extract_alternative_model(exc_msg)
                raise ModelNotAvailableError(
                    message=exc_msg,
                    model="",
                    alternative=alt,
                ) from exc
            if _is_payment_required(exc) or (category == "credit" and not _is_result_prose(exc)):
                raise OutOfCreditError(exc_msg) from exc
            logger.warning("Utility query '%s' failed: %s", label, exc)
            return None

        full_text = "\n".join(collected_text)
        parsed = extract_json_from_text(full_text)
        return parsed if parsed else None

    def _track_utility_tokens(self, result: ResultMessage, label: str) -> None:
        """Extract token usage from a utility query's ResultMessage.

        Args:
            result: The ResultMessage from the utility query.
            label: Human-readable label for log messages.
        """
        tok_in, tok_out = self._extract_tokens(result)

        if tok_in or tok_out:
            self._dashboard.add_tokens(tok_in, tok_out)

        self._budget.record(result, self._model_config.resolve("utility", "planner"))
