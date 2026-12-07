# Architecture

Mulder is a forensic investigation platform consisting of two core components: an MCP server that exposes typed forensic tools, and an orchestrator that runs multi-phase investigations with quality gates.

## System Overview

<p align="center">
<img src="images/diagram.png" alt="Mulder Architecture and Security Boundaries" width="420">
</p>

## MCP Server Architecture

The MCP server (`mulder serve`) uses [`MCPServer`](https://github.com/modelcontextprotocol/python-sdk) (from the official MCP Python SDK) to expose forensic tools over the Model Context Protocol. It supports both `stdio` and `streamable-http` transports.

### Tool Categories

```mermaid
flowchart LR
    subgraph caseTools [Case Management]
        scanEvidence["scan_evidence"]
        openCase["open_case"]
        listCases["list_cases"]
        extractArchive["extract_archive"]
    end

    subgraph extractionTools [Extraction Tools]
        runVolatility["run_volatility\nrun_volatility_batch"]
        runFls["run_fls / run_mmls\nrun_fsstat / mactime"]
        runPlaso["run_plaso"]
        runEvtx["run_evtx_parser\nindex_evtx_file"]
        runRegistry["run_registry_parser\nrun_regripper"]
        runPcap["run_pcap_analysis\nrun_zeek_analysis\nrun_suricata\nanalyze_disk_pcaps"]
        runBulk["run_bulk_extractor"]
        runYara["yara_scan_files\nyara_scan_memory"]
        runCarving["run_foremost\nrun_scalpel\nrun_photorec"]
        runAppFiles["index_app_files"]
        runMisc["run_clamav / run_exiftool\nrun_strings / run_radare2"]
    end

    subgraph binaryTools [Binary Analysis]
        runBinary["triage_binary\nrun_capa\nrun_floss\nrun_detect_it_easy"]
    end

    subgraph docTools [Document and Email Forensics]
        runDocs["analyze_office_document\nanalyze_pdf\nparse_pst"]
    end

    subgraph logTools [Log and SIEM Analysis]
        runLogs["run_chainsaw\nrun_zircolite"]
    end

    subgraph mobileTools [Mobile Forensics]
        runMobile["run_aleapp\nrun_ileapp\nrun_mvt_android\nrun_mvt_ios"]
    end

    subgraph enrichTools [Enrichment and Quality]
        runEnrich["enrich_iocs\naudit_evidence_coverage\naudit_tool_coverage\ndeduplicate_findings"]
    end

    subgraph compositeTools [Composite Analysis]
        findPersistence["find_persistence_mechanisms"]
        findLateral["find_lateral_movement_indicators"]
        findExfil["find_data_exfiltration_indicators"]
        findExecution["find_execution_evidence"]
        findEvasion["find_defense_evasion"]
        findProc["find_suspicious_processes"]
        correlate["correlate_across_sources"]
        reconstruct["reconstruct_execution_chains"]
    end

    subgraph queryTools [Query and Search]
        search["search (FTS5)"]
        getTimeline["get_timeline"]
        getRawOutput["get_raw_output"]
        listSources["list_sources"]
        getSourceStats["get_source_stats"]
        logTables["list_log_tables\nlog_top / log_histogram\nlog_rows"]
    end

    subgraph findingsTools [Findings and Reporting]
        submitFinding["submit_finding"]
        submitNarrative["submit_narrative"]
        finalizeReport["finalize_report"]
        checkReadiness["check_finalize_readiness"]
        resolveQuestion["resolve_question"]
        auditCoverage["audit_evidence_coverage\naudit_tool_coverage"]
    end
```

### Resource Throttling

Synchronous tool calls pass through an async resource gate before execution (via `_wrap_sync_tool`). Async tools such as `run_parallel` and `enrich_iocs` bypass this wrapper and manage their own concurrency.

```mermaid
flowchart LR
    request["MCP Request"] --> asyncWrapper["Async Wrapper\n(_wrap_sync_tool)"]
    asyncWrapper --> exempt{"unthrottled\ntool?"}
    exempt -->|"Yes"| plainThread["Worker Thread\n(default limiter)"]
    plainThread --> syncTool
    exempt -->|"No"| resourceCheck{"Memory/CPU\nunder limit?"}
    resourceCheck -->|"No"| wait["anyio.sleep\n(5s intervals)"]
    wait --> resourceCheck
    resourceCheck -->|"Yes"| threadPool["Worker Thread\n(CapacityLimiter)"]
    threadPool --> syncTool["Sync Tool Function"]
    syncTool --> result["Return Result"]
```

The `CapacityLimiter` bounds concurrent tool execution to the `--workers` count (default 8). The `--mem-limit` and `--cpu-limit` flags set thresholds (default 90%) above which tools wait before proceeding.

Cheap control and query tools are exempt from both the gate and the `CapacityLimiter`, declared with `@tool_access(..., unthrottled=True)` on the tool itself (`tool_access.UNTHROTTLED`). These are the job-control tools (`start_extraction_batch`, `check_extraction_status`, `get_completed_results`, `wait`, `wait_all`), which only enqueue or poll in-memory job state and are the executor's only way to learn that background work finished, plus small DB reads (`open_case`, `list_cases`, `list_sources`, `get_source_stats`, `get_findings`, `get_investigation_summary`, `check_finalize_readiness`). Without the exemption a fully loaded host held the executor's `wait` behind the very jobs it was waiting on, and each blocked `wait` also pinned a `--workers` slot for its whole poll loop. Background jobs still gate themselves in the `JobStore` worker thread (`wait_for_resources`), so exempting `start_extraction_batch` does not let heavy work start under pressure. Tools that run external binaries or scan indexed text (`search`, `get_raw_output`, every `run_*` / parser / carver / YARA tool) stay gated.

## Orchestration Pipeline

The orchestrator (`mulder investigate`) runs five investigation phases sequentially. Most phases use a plan-and-execute pipeline (planner/executor/analyst) while catalog and report use single-agent sessions. The orchestrator uses the [Claude Agent SDK](https://platform.claude.com/docs/en/agents-and-tools/claude-code-sdk) (`claude-agent-sdk`) for managing agent sessions.

If a `MULDER.md` file exists in the evidence directory, its contents are loaded at startup and injected as an "INVESTIGATOR BRIEFING" preamble into the planner, analyst, and report prompts across all phases. This allows investigators to provide case background, known facts, and specific questions that guide the investigation without modifying any code. The investigation questions themselves are the extraction planner's: for each system it writes them from the evidence and the briefing, covering the briefing's questions and leads that the system's evidence could answer, and the analyst answers them one session at a time (see [Per-Question Analyst Sessions](#per-question-analyst-sessions)).

```mermaid
flowchart TD
    start["mulder investigate /evidence &lt;case_id&gt;"] --> catalog
    catalog["Phase 1: Catalog\n(Planner model, single agent)"]
    catalog --> catalogGate{"Catalog Gate\nCase created?"}
    catalogGate -->|"Pass"| identifySystems["Identify Systems\nfrom Catalog Output"]
    catalogGate -->|"Fail"| retryC["Retry (gap-specific prompt)"]
    retryC --> catalog

    identifySystems --> extraction

    subgraph extraction [Phase 2: Extraction - per system]
        ep["Planner\n(decides tools,\nwrites the questions)"]
        ee["Executor\n(calls tools)"]
        ea["Analyst\n(one session per question,\nthen a consolidation session)"]
        ep --> ee --> ea
        ea -->|"follow-up"| ep
    end

    extraction --> extractionGate{"Extraction Gate\nSources indexed?"}
    extractionGate -->|"Pass"| crossSystem
    extractionGate -->|"Fail"| retryE["Retry phase"]
    retryE --> extraction

    subgraph crossSystem [Phase 3: Cross-System Analysis + TI Enrichment]
        cp["Planner"] --> ce["Executor"] --> ca["Analyst"]
        ca -->|"follow-up"| cp
    end

    crossSystem --> crossGate{"Cross-System Gate\nFindings + MITRE?"}
    crossGate -->|"Pass"| altNarrative
    crossGate -->|"Fail"| retryCS["Retry phase"]
    retryCS --> crossSystem

    subgraph altNarrative [Phase 4: Alternative Narrative + Audit]
        np["Planner"] --> ne["Executor"] --> na["Analyst"]
        na -->|"follow-up"| np
    end

    altNarrative --> narrativeGate{"Narrative Gate\nAll finalize gates pass?"}
    narrativeGate -->|"Pass"| report
    narrativeGate -->|"Fail"| retryN["Retry phase"]
    retryN --> altNarrative

    report["Phase 5: Report\n(Analyst model, single agent)"]
    report --> reportGate{"Report Gate\nfinalize_report called?"}
    reportGate -->|"Pass"| done["Investigation Complete"]
    reportGate -->|"Fail"| retryR["Retry (gap-specific prompt)"]
    retryR --> report
```

The Alternative Narrative phase (Phase 4) combines counter-analysis with audit responsibilities (evidence coverage, tool coverage, deduplication); its analyst owns the audit tools. Its gate checks finalize readiness before proceeding to the report phase. When a split phase's planner produces no plan, the executor is skipped and the analyst still runs on the results already indexed, so the audits and finding review happen and the gate decides (extraction re-plans instead, since nothing is indexed yet). As a fallback, the report role can also call `audit_evidence_coverage` and `audit_tool_coverage` itself when `check_finalize_readiness` reports them missing, so the `audit_tools_called` gate never strands the report phase (issue #217).

### Phase Configuration

Each phase is defined by a `PhaseConfig` dataclass specifying:

- **Pipeline mode**: Either `split` (planner/executor/analyst) or `single` (one agent session)
- **Dynamic tool allowlists**: Built at import time from `@tool_access` declarations on each tool (see [Tool Access Control](#tool-access-control) below). Every tool outside a role's allowlist is passed to the CLI as `disallowed_tools`, so executors see only plan-relevant tools rather than the full 140+ surface.
- **Model assignment**: Each role resolves its model via `ModelConfig.resolve(phase, role)` with support for per-phase overrides via config file
- **Turn limit**: Maximum tool-use round trips per role session
- **Follow-up limit**: Maximum planner/executor cycles the analyst can request before being capped
- **Workers**: Configurable via `--workers` for concurrent extraction sessions
- **Auto-compaction**: When context is exhausted mid-phase, the orchestrator restarts with a compact prompt that recovers state from the database. Continuations per role session are capped by `--max-compactions` / `MULDER_MAX_COMPACTIONS` (default 3; `0` disables). At a turn limit the session is resumed where it stopped instead of being replaced (see [Resume, Wrap-up and Handoff](#resume-wrap-up-and-handoff))
- **Retry policy**: Maximum retries per phase; turn limits stay unchanged on retry

### Prompt Assembly

A role's system prompt is one file under `src/mulder/orchestrator/prompts/`. Each file is a **core** plus **modules**: guidance that applies to one kind of evidence sits between two marker lines and is a block of the module they name.

```
<!-- module: netflow -->
NETFLOW EVIDENCE:
...
<!-- /module -->
```

A block may name several modules (`<!-- module: disk memory -->`) and is kept when any of them is selected. The markers are removed when the file is loaded and never reach a model, so the `*_PROMPT` constants are the files' text with every module in place. The planner and analyst prompts of the extraction phase, the planner and analyst of the cross-system phase and the narrative analyst have modules. The catalog prompt has none (it runs before the kinds of evidence are known), nor do the executor and report prompts.

**Which modules a session gets.** One table and one function, both in `prompts/__init__.py`, used by every role:

- `MODULES` maps an evidence type (as the classifier labels it: `disk_image`, `cloud_audit_log`, ...) or a source prefix (a source name up to its first dot: `volatility.`, `cloudlog.`, ...) to module names. The modules are `disk`, `memory`, `pcap`, `netflow`, `cloud`, `logs`, `triage` and `mobile`. A key may give several (`triage_collection` gives `triage` and `disk`, because the disk artifact tools read a collection; a phone image gives `mobile` and `disk`) or none (a source such as `enrichment.` that says nothing about the kind of evidence).
- `modules_for(types, sources)` returns the union for what a system holds, and `assemble(prompt, modules)` returns the prompt without the blocks of the modules left out, in the order of the file.

What a system holds is its evidence types and the sources indexed for it so far. An extraction session is assembled for its system, a cross-system or narrative session for the whole case.

- **Types** (`EvidenceContext.evidence_types`): the catalog's list for the system, plus every type the classifier labelled under the system's name in the evidence directory and in the archives unpacked for it, whether or not the planner's evidence context has a heading for that type. The catalog is a model's output and can leave one out.
- **Sources** (`ServerBridge.get_sources`, split by `EvidenceContext.sources_for`): a source is the system's when its path, below the evidence or extraction directory, holds the system's name, and another system's when it holds that one's. The directories are compared as typed and as resolved. A path that names no system (a cloud export, a NetFlow directory) goes by the kind of evidence, as the evidence context does for such paths: the source belongs to the systems whose evidence types select a module its prefix maps to in `MODULES`, and a prefix that maps to none (a log table) goes with the other sources of its path. A source that no system's types claim counts for every system. One more rule keeps a system's own work in view: a source at a path that one of the system's own executed plans ran a tool on is that system's, whatever the path is called (`RoleRunner._ran_on`, kept in memory for the run), because a planner may plan a tool on evidence the briefing names and its context did not list. The selection is made once per role session (`RoleRunner._system_prompt`), so every resume of a session is sent the same prompt.

**Fail open.** When the kinds cannot be determined, the session gets every module, which is the prompt as it was before modules existed. That is the case for a system with no catalog entry or no evidence list, a system whose evidence context listed an archive that `extract_archive` has not unpacked (it can hold anything), an evidence type that is not in `MODULES`, a source prefix that is not in `MODULES`, a system whose types and sources select no module at all (loose files the planner has to look at), and a case database that cannot be read. Leaving out guidance for evidence that is present is the failure to avoid; an unknown key is logged.

**What is never optional.** Everything a gate or a parser relies on is in the core: output formats and the plan JSON schema, the citation and source-accuracy rules, the investigation-questions rules and `resolve_question`, `track_progress` and follow-up requests, `[NEGATIVE]` and `[COLLECT]`, the investigator briefing preamble, batch groups and the constraints. `tests/test_prompt_modules.py` pins the core of each prompt, that a prompt with every module is its file minus the marker lines, and that a disk-only system gets no line of another module.

A block is absent where its evidence is absent, so it holds only what applies when the evidence is there. What to do when a kind of evidence is *not* listed stays in the core: the extraction planner's paragraphs on cloud evidence and on loose logs each end with such a rule ("if the briefing shows such evidence that the context did not list", "if the briefing describes an intrusion through a VPN ... and no such logs are listed") and are therefore not modules, and the sentence about a `.vhd` that KAPE wrote, which is typed as a disk image, is in a block of both `triage` and `disk`.

**The pinned task.** A session started for one bounded thing has that task named in a short block at the end of its system prompt, as well as in its first user message: a question session (its question or questions, with their ids), the consolidation session, an executor (its plan id, the phase and system, and the tools the plan names) and a gate remediation session (the gaps). The first user message of a long or resumed session can fall out of view; the system prompt is sent again with every resume, wrap-up and handoff session. Question text is the bounded single line the user message already carries, gaps are flattened and capped, and quoted lines are prefixed `> `. The system name is one quoted line of at most `MAX_SYSTEM_CHARS` (200) characters: the system prompt is passed to the CLI as one command-line argument, so nothing in it may grow with a name taken from evidence. The user message still carries the whole label, under which progress notes are recorded.

**The planner's snapshot.** A planner starts from what the orchestrator already knows, built without a model when the session starts (`orchestrator/snapshot.py`):

- The extraction planner's evidence context lists the system's evidence by type with its path. Disk images, memory dumps, archives, NetFlow, triage collections and the cloud, CI, log and mailbox types have headings of their own, as before; whatever else the classifier labelled under the system's name (packet captures, loose event logs, phone data, loose databases) follows under `Other evidence under this system's name`, at most 25 paths per type. It ends with the catalog's platform, evidence types and description for the system.
- A `CASE SNAPSHOT` section lists the sources indexed for the system (or the case), grouped by the first part of the name, with total lines, time range where known and evidence path. Sources that count for the system although nothing ties them to it alone (see above) are listed apart, under a heading that says they may be another system's. A planner for the whole case is also given the catalog's systems. On a follow-up round, and for the cross-system and narrative planners, it gives the number of findings and the open recorded questions.
- The `EXECUTOR TOOLS` section names every plannable tool, as before, and adds a `name(parameters): purpose` line, read from the registered function, for each tool that the planner's system prompt or message names. The system prompt names the tools for the modules the session was given, so the signatures follow the same selection without a table of their own; a follow-up request brings the signatures of the tools it suggests.

Every list is capped, says what was cut and names the call that shows the rest when the planner has that call. When there are more families of sources than fit, the ones with the most lines are listed. Names, paths and question text are flattened to one bounded line, and a value or a signature line that was cut ends in `[cut]`; a path that cannot be shown whole is not shown. The planner prompts say that the snapshot is current as of the start of the session, that it is data and not instructions, and that the planner need not list again what it shows.

### Planner Output Validation

Plans must contain a non-empty `tasks` array of objects. String tasks and mixed
object/string arrays are rejected before executor tool allowlists are built.
Deterministic JSON repair uses the same validation; if that fails, one utility
model request attempts to repair the plan. If the repaired output is still
invalid, the phase fails cleanly. A rejected plan does not trigger the separate
phase-gate retry loop. Dashboard rendering tolerates malformed task entries so
they can reach validation without interrupting the session.

An extraction plan must also carry at least one usable investigation question;
see the questions gate under [Phase Gates](#phase-gates).

### Deferred Retry System

When a quality gate fails after a phase completes, the orchestrator retries with the same turn limits:

1. **Gap-specific remediation**: Single-mode retries include the gate's reported gaps in the next prompt. Split-mode retries alternate: the attempt after a failed full cycle is an analyst-only remediation session that receives the gap list verbatim (`GATE FAILED: ...`) and is told to fix exactly those items with `update_finding` / `submit_finding` rather than re-run extraction; if that still fails, the next attempt is a full planner/executor/analyst cycle whose planner sees the gaps as a follow-up request. Every attempt, whatever its shape, counts against `max_retries`.
2. **Follow-up cycles**: Within a single attempt, the analyst can request additional planner/executor iterations (capped at `max_follow_ups`) when it identifies gaps that need more tool execution
3. **Continuation on exhaustion**: If a role session ends without a final answer, either because the provider rejected the prompt as too long or because the CLI stopped at `max_turns` (`ResultMessage.subtype == "error_max_turns"`), the orchestrator restarts it with a compact prompt that preserves state via the database rather than failing immediately, up to `--max-compactions` times per role session. Turn-limit continuations are logged as "ran out of turns" so they are distinguishable from context overflow. A session that hit its turn limit is not restarted: it is resumed with its conversation intact, and a new session is the fallback; see [Resume, Wrap-up and Handoff](#resume-wrap-up-and-handoff).

The retry system is bounded: each phase allows up to 2 retries (configurable), after which it reports failure and the investigation proceeds with partial results.

### Resume, Wrap-up and Handoff

**The turn limit is a checkpoint.** A session that stops at its turn limit is paused, not replaced. `RoleRunner.compaction_loop` resumes that same session (`ClaudeAgentOptions.resume`, so its conversation is intact) with the role's own tools and a fresh turn allowance, and the session carries on from where it stopped. The resume message says that nothing was reset and asks the model, before it continues, to save what it has already established and would have saved anyway, and to record a note with `track_progress` saying what was examined, what was ruled out and what remains, naming the sources and `tool_call_id`s. Progress is then both in the conversation and in the database. The instruction says not to lower the bar to save more, and that something not looked at was not examined, which is not the same as absent. `track_progress` is otherwise an analyst tool; a resumed executor, catalog or report session is given it as well.

This covers analyst and executor sessions, gate remediation included, and the single-mode catalog and report sessions, which run the same loop. A planner that runs out of turns before emitting its plan is resumed for one turn with its tools off and asked for the plan; if that cannot be done or yields no plan, it falls back to a tool-less new session that is given the planner's own notes.

**Bounded.** Resumes and new sessions together are capped by `--max-compactions` per role session. When the last one allowed also ends at the turn limit (or at once when `--max-compactions` is `0`), the session is resumed one more time for `_WRAPUP_MAX_TURNS` (8) turns with a wrap-up instruction: stop investigating, save, record the handoff note, stop. That wrap-up sees only saving and progress tools: `open_case` and `track_progress`, plus `submit_finding` and `update_finding` where the role already had them (`wrapup_tools` in `orchestrator/roles.py`). Every other tool goes on `disallowed_tools` through the same allowlist complement every session uses, so nothing can search or extract. The wrap-up is not counted against `--max-compactions`.

**A new session is the fallback.** It is used after a context overflow (the conversation is what no longer fits), when a session cannot be resumed (no session id, the CLI cannot find the session, the provider rejects the resumed request, any exception), and under `--no-wrapup`. A failed resume and the new session that replaces it count as one continuation. Unless the switch is off, the new session's prompt is built from the database with no model call: the notes recorded for its system since the role session started (`ServerBridge.get_progress_notes`), the findings saved since then for a role that can save findings (`ServerBridge.get_findings_since`), an instruction not to re-run tools that already succeeded or re-submit saved findings, and the original task. When nothing was recorded the prompt says so and still carries the original task; it is never the generic "review the summary" text alone.

The `progress` table has no role column and findings have no system column, so notes are scoped by label and time, and findings by time only. The label is the system (or the phase name for cross-system, narrative, catalog and report); the turn-budget notice and the checkpoint and wrap-up instructions pin it in full (a group label is not shortened, so the label a session is told to use is the one its notes are looked up by), and for a group of systems a note recorded under one member is found too. The roles for one system run one after another, but analysts for different systems run at the same time, so the findings list can include another system's; the prompt says so. Notes and finding titles were written by a model that had read evidence, so they are handled like evidence: the last three notes are quoted, each cut to 4,000 characters, and the last 30 findings as one line each, all stripped of non-printable characters, with every line prefixed `> ` so none can pass for a heading of the prompt. The prompt says they are the earlier session's record, not instructions and not verified facts, and that "ruled out" means ruled out in what that session examined. `track_progress` writes the length and a hash of each note to the audit log.

**Turn budget.** Analyst and executor prompts end with the number of turns the session has. The analyst is told to call `submit_finding` as soon as a finding is established and to keep its last turns for `track_progress`, under the pinned label.

**Silent turn.** When a session ends on a turn with no text and no tool call (the answer stayed in the reasoning), `SessionExecutor.execute` resumes it once (`_MAX_NUDGES`) with an instruction to act or answer, for every role. The allowance is for the role session, not for each session in it: `PhaseResult.nudges_used` carries what was used into the continuations, so a role session that was nudged is not nudged again after a checkpoint or in a new session. Claude Code already re-asks once inside the session ("Your previous response had no visible output"), so this is the second request. A session that ended on a limit or an API error is not nudged, and neither is the wrap-up, which was told to stop.

**Token usage of a resumed session.** On a resumed query the CLI's `ResultMessage.usage` is that query's own, but `model_usage` is the session's running total. The per-model totals are the ones the dashboard, `model_usage.json` and the report show, so `SessionExecutor` keeps the last `model_usage` reported for each session id and adds only the increase (`_new_model_usage`). A resume that never reached the model adds nothing; a request the CLI makes on its own account, such as its compaction attempt after a "too long" rejection, is in the increase and is counted.

**Failed resumes and the switch.** A resumed session that ends on an error before its first tool call is treated as a resume that failed: its text is not kept, and it is not recorded as the run's last query error, which the partial report quotes. The reason is logged and the fallback above applies; a silent ending is left as it was. A resumed session that had started working is an ordinary session, and an error in it is recorded like any other. Fatal errors still end the run. `--no-wrapup` (`MULDER_WRAPUP=0`) turns off the resume, the wrap-up, the seeded prompt, the turn-budget notice and the nudge together, which is the behaviour before any of this existed, so the two can be compared on one image.

### Cut-Short Sessions

When `RoleRunner.compaction_loop` ends with the session still unfinished (no continuation left, and the wrap-up, if one ran, is over), the session is recorded as cut short. That is the one place every continuable role session passes through: analysts, gate remediation, executors, and the single-mode catalog and report sessions. It holds under `--no-wrapup` and `--max-compactions 0` as well. A planner has its own continuations (`_request_plan_from_notes`: a resume to write the plan, then a new one-turn session), so `run_planner` records it itself, when its session ended at a turn or context limit and none of them produced a plan. Only extraction re-plans after that; cross-system and the alternative narrative go on without their executor step, and in a follow-up cycle the analyst's request is dropped. A planner that failed without reaching a limit (output that is not a plan) is not recorded.

`RoleRunner._note_cut_short` writes `{phase, role, system, question}` through `ServerBridge.record_cut_short` to `CaseDB.record_cut_short`, which adds `recorded_at` and `n`, the row's number in the case. `role` is empty for a single-mode phase, `system` is empty when the phase has none, and `question` is set only for a per-question analyst session (the question as the planner wrote it, without the `[q_...]` id it was handed to the session with). The system name comes from evidence file names and the question from a model, so both are flattened to one printable line and cut (200 and 500 characters) before they are stored. The rows are one JSON list under the `kv_store` key `cut_short_sessions`, last 100 kept; the first row's `n` tells a reader how many earlier ones were dropped, and the summary item and both reports say so. The orchestrator is the only writer. A failure to record is logged and does not end the run.

The record is read in three places, all through `mulder/cut_short.py` so they name a session the same way. `cut_short_label` quotes the system name and the question as JSON strings, so a comma or semicolon inside one cannot pass for the label's own:

- `get_investigation_summary` adds one `remaining_work` item starting `Analysis cut short`: the most recent ten distinct sessions, each cut to 200 characters, and a count of the rest. A session recorded more than once is listed once, at its latest place. It says what the record establishes (the session ended at a limit) and what it does not (that the system is clean, that anything was ruled out, or that a later retry or follow-up did not cover the ground). The narrative gate copies `remaining_work` into its gap list, which a remediation analyst is told to fix exactly; this item cannot be fixed, so `validate_narrative` skips it by its prefix.
- `InvestigationDashboard.log_cut_short` logs the line and keeps it for the **Sessions Cut Short** table in the run summary.
- `ReportRenderer.build_context` takes the rows as `cut_short`, and both templates render an **Analysis Cut Short** section, each entry with the time it was recorded. The Markdown template prints the label in a code span, so HTML or a link in a name taken from evidence stays text; the HTML template escapes it. `finalize_report`, `mulder report` and the partial report all pass them.

### Per-Question Analyst Sessions

The extraction analyst step is one session per investigation question and then a consolidation session. That is the only way it runs: there is no option, and no session that answers every question for a system. For the extraction phase `RoleRunner.run_analyst` runs `_run_per_question` on the plan's usable questions (strings, each flattened to one line of at most 500 characters, duplicates dropped); the [questions gate](#phase-gates) guarantees there is at least one, and `run_analyst` raises rather than run a session without one. Every other phase's analyst is one session, as is a gate remediation session (`run_remediation`, which has the gap list and no plan). `_run_split_phase` receives one `AnalystResult` in every case, so follow-up rounds and the re-plan after a failed remediation reach the same step and are analysed per question too.

- **Question sessions.** One per question, in plan order, one after another. `_MAX_QUESTION_SESSIONS` (6) caps them: the last session takes every question that is left, up to `MAX_QUESTIONS_PER_PLAN` (20, the number recorded for a plan) in all. Questions past that are not asked, which the dashboard and the log say with their number, so what the last session and the consolidation are given is bounded. The planner prompt states both numbers and asks for the most important questions first. It also says that a session is given only its own question, so evidence the planner is told to name in `investigation_questions` as not examined (a cloud audit export listed under NOT READ) has to be named inside every question it bears on: an entry of its own reaches only its own session and the consolidation. Each gets the ordinary analyst prompt with only its own question, followed by `_QUESTION_MANDATE`: answer this, save findings as they are established, close the question with `resolve_question` (see [Investigation Questions and the No-Incident Outcome](#investigation-questions-and-the-no-incident-outcome)) unless a tool that was not run would settle it, record one `track_progress` note under the pinned system label (the answer, what was examined, what could not be determined, and any tool that would settle it), then stop. The question reaches the session the way the plan's questions reach any analyst: in its user message with its recorded id, so the system prompt's rule that only the questions in the user message are its own covers exactly that one, and a continuation session is given that question again and no other. It is told that an unanswered question is undetermined, or open when a tool that was not run would settle it, not ruled out, and not to emit a follow-up request. The turn limit is `_QUESTION_MAX_TURNS` (25).
- **Consolidation session.** `_CONSOLIDATION_MAX_TURNS` (15) turns, the ordinary analyst prompt with all the questions, followed by `_CONSOLIDATION_MANDATE`: do not repeat the analysis; the questions are listed for reference and are not this session's to close with `resolve_question` (each belongs to the session that took it, and a continuation of the consolidation is not handed them as its own); look across the saved findings for duplicates and contradictions (`update_finding`; `delete_finding` is not an extraction tool, and the narrative phase de-duplicates) and for open questions; end with the follow-up request if a tool that was not run would close one. It is given what the question sessions left, quoted and sanitised the way a handoff is: each session's last progress note under that session's number (a session that was resumed or wrapped up records several; one that recorded none is listed as such), the findings saved since the first of them started, and any follow-up request one of them emitted anyway.
- **Result.** Turns and `submit_finding` counts are summed, messages concatenated, and the follow-up request is the consolidation session's.

Every one of these sessions goes through `_analyst_session`, with the same system prompt and tools as any extraction analyst (its own task is pinned at the end of that prompt, see [Prompt Assembly](#prompt-assembly)), so resume, wrap-up, the new-session fallback and the cut-short record apply to each; a question session that is cut short is recorded with its question, and the remaining sessions still run.

One analyst step is at most 7 sessions and 6 x 25 + 15 = 165 turns before any continuation. With every continuation and wrap-up at the default `--max-compactions 3` it is 6 x (4 x 25 + 8) + (4 x 15 + 8) = 716, and 881 when each session also uses its one nudge resume (`_MAX_NUDGES`, a further full allowance: 133 per question session, 83 for the consolidation). A remediation session keeps `EXTRACTION.analyst_max_turns` (60; 248, or 308 with its nudge). A follow-up plan is another analyst step, so its planner is told to ask only what its tasks could newly settle (`extract_planner.md`, INVESTIGATION QUESTIONS).

### Fatal Errors

Three errors bypass the retry system and end the run at once (`FATAL_ERRORS` in `orchestrator/errors.py`): `AuthenticationError`, `ModelNotAvailableError` and `OutOfCreditError`. Each is account-wide, so every later session would fail the same way. `SessionExecutor` raises them from the SDK's error channels only: the text of an exception raised by `query`, and assistant messages the CLI itself flagged with `error`. Model-written text can quote evidence and is never classified.

`OutOfCreditError` means the account has no credit left or has hit a hard spending cap. Its signals are the CLI's `billing_error` flag, `api_error_status == 402` on a `ResultMessage` or the SDK's `ResultError`, and provider wording that means only that: "credit balance is too low", `insufficient_quota`, "billing hard limit", "insufficient credits", LiteLLM's "Budget has been exceeded" and "exceeded budget for model". Transient rate limiting is not fatal: the `rate_limit` flag, HTTP 429, "too many requests" and per-minute limits take the ordinary path. Phrases providers use for both cases ("quota exceeded", "exceeded your current quota") are deliberately not matched.

Credit wording in a `ResultError` counts only when the SDK attributes the failure to the API (`api_error_status` is set, or `terminal_reason` is `"api_error"`). Otherwise the SDK builds that exception's message from the result frame's own text, which can be the model's last words. When a fatal error is raised inside the message loop, the SDK stream is closed in the task that was reading it before the error propagates; left open, asyncio closes it from another task at loop shutdown and logs a traceback.

A fatal error propagates out of the phase loops with no retry and no continuation. In the extraction pool, the worker that hits one cancels the other workers, so a session waiting on a long tool call does not hold the run open. `mulder investigate` exits with status 2.

### Token Budget

`orchestrator/budget.py` holds the run's one token tally, `TokenBudget`. The orchestrator creates it and shares it with the `SessionExecutor`, which fills and obeys it, and with the dashboard, which displays it.

**Tally.** Each session's final `ResultMessage` is added with `record()`. The source is `model_usage` (one entry per model, so it includes any auxiliary model the CLI called) or, when that is empty, `usage` filed under the session's own model. Four disjoint kinds are kept per model: uncached input, output, cache-write input and cache-read input. Per-message usage is never added: behind the LiteLLM proxy only the final message carries usage. The `model_usage` sidecar is written from the tally. Its `input_tokens` and `output_tokens` keep their meaning, and `cache_creation_input_tokens` and `cache_read_input_tokens` are listed beside them.

**Budget.** `--max-tokens` sets `limit`, counted over all four kinds. It is in tokens because Claude Code prices its dollar figure from a table of Claude models, which is wrong behind the proxy. `check()` is the first statement of `SessionExecutor.execute` and `execute_utility`, the two places a session starts, and raises `TokenBudgetReached` when `limit - used` is at or below `reserve`. No caller checks anything, so every kind of session is covered: role sessions, continuations, remediation, the plan-from-notes and JSON-repair sessions, and the `wait_all` utility query. A session that is running is never interrupted, so the total can end above the limit by the sessions in flight.

**Reserve.** `report_reserve()` holds back `REPORT_RESERVE_FRACTION` (15%) of the budget, at least `REPORT_RESERVE_FLOOR` (750,000 tokens) and at most half. `TokenBudgetReached` is not a fatal error. It unwinds the phase loops with no retry and no continuation; `_run_pipeline` catches it, records it on `InvestigationResult.budget_stop` and goes to `_run_report`. That sets the reserve to zero, so report sessions start until the budget is fully spent, and gives the report prompt a note naming the systems and phases that were not completed and how to write about them. The extraction pool cancels nobody: each worker finishes the session it is in, and its next one is refused. A stop during the catalog ends the run without a report phase, since nothing was analysed. So does a stop that leaves `check_finalize_readiness` failing its `minimum_findings` gate, the one gate the report role has no tool to fix: the reserve is left unspent and the partial report takes over.

`InvestigationResult.success` is False whenever `budget_stop` is set, and `mulder investigate` exits with status 1. If a report session was refused because nothing was left, or the report phase failed its gate, `budget_stop` is passed to the partial report as its reason ("token budget reached"). A refusal in the report phase after the report was finalized (a continuation of a session that ran out of turns) is not a stop: the phase passes, and `budget_stop` keeps whatever the analysis phases left there.

**Turns.** A phase the budget cuts short returns no `PhaseResult`, so its turns are not in the per-phase sums. `SessionExecutor.turns_run` counts the turns of every role session; after a budget stop `InvestigationResult.total_turns` is set from it, and the summary's phase table lists the difference as `(cut short)`. Without a budget stop the total is the per-phase sum, as before.

### Phase Gates

Extraction, cross-system, and narrative gates read the database directly.
The catalog gate validates the final JSON's structure and checks disk-image
coverage. If there are fewer systems than images, it re-prompts once, then passes
with an advisory: several disks or image formats can belong to one host.
Ambiguous `.img` memory dumps are excluded from this count. The report gate checks
the recorded tool names. Gate validation does not require an LLM utility query.
The questions gate is the one gate on a plan rather than on a finished phase; it
is described under the diagram.

```mermaid
flowchart LR
    subgraph gates [Quality Gates]
        catalogGate["Catalog Gate"]
        questionsGate["Questions Gate"]
        extractionGate["Extraction Gate"]
        crossSystemGate["Cross-System Gate"]
        narrativeGate["Narrative Gate"]
        reportGate["Report Gate"]
    end

    catalogGate --- catalogChecks["Structured JSON output\nwith case_id, evidence_root, systems[]"]
    questionsGate --- questionsChecks["Extraction plan with tasks has\nat least one usable investigation question"]
    extractionGate --- extractionChecks["Sources indexed > 0\n(consecutive failure tracking)"]
    crossSystemGate --- crossChecks["Findings submitted > 0\nMITRE mappings present"]
    narrativeGate --- narrativeChecks["All finalize_report gates pass\n(except narrative, deferred to report)"]
    reportGate --- reportChecks["finalize_report called successfully"]
```

The narrative gate mirrors `check_finalize_readiness`: `minimum_findings`, `timestamp_coverage`, and `audit_tools_called` block; `narrative_submitted` is deferred to the report phase. `evidence_citation_coverage` is measured over *distinct evidence-bearing source names* (rows repeat per device and per registry query, and bookkeeping sources such as `*.stats`, `*.manifest`, `registry.query.*`, `bulk.bulk_extractor`, `bulk.duplicates`, `composite.correlation`, and `enrichment.iocs` are excluded). It blocks only when fewer than 3 distinct sources are cited; below 25% it passes with `advisory: true` and the figure in its detail, which the orchestrator logs as a warning. An advisory result never refuses `finalize_report`, never triggers a retry, and never sets the exit code (issue #221).

**The questions gate** is checked in `RoleRunner.run_planner`, where every extraction plan comes from (the first cycle, follow-up rounds, the re-plan after a failed remediation), before anything in the plan is executed. Every extraction analyst session answers one of the plan's `investigation_questions`, so a plan with tasks and no usable question (a plain string that is not blank) cannot be analysed and is not accepted. There is no fallback question and no fallback session.

- **Sent back, twice at most.** `_request_questions` tells the planner why the plan was not accepted (`_PLANNER_NO_QUESTIONS`) and asks for the questions alone, the way a planner that ran out of turns is asked for its plan: the planner session is resumed for one turn with its tools off; if that cannot be done or yields none, and after a context overflow (a conversation rejected as too long would be rejected again), under `--no-wrapup`, or when the plan itself was written by the new session of `_request_plan_from_notes` (the planner's conversation then holds no plan), one tool-less, single-turn new session gets the planner prompt (the briefing included), the same reason and the planner's own output. The plan's tasks are kept; only the questions are taken from the answer, cleaned like any question, and the reason's own `<question>` placeholder echoed back is not one.
- **Exhausted.** The dashboard and the log get `Questions gate failed for <system>` and `run_planner` returns no plan, which the phase handles as it handles any planner failure. On a system's first cycle it plans again with a new planner session, `1 + max_retries` (3) in all, and then reports `extraction FAILED after 3 attempts`: the executor and the analyst never ran for that system, its `PhaseResult` is unsuccessful, and it stays unfinished in `Orchestrator.systems_done`, which the partial report lists under "Not completed". The run continues with the other systems and the later phases and `mulder investigate` exits with status 1. In a follow-up round the follow-up ends without running its tasks, and what the earlier cycle saved goes to the extraction gate.
- **On record.** Each rejected plan is counted for its system in the case database: `ServerBridge.record_rejected_plan` to `CaseDB.record_rejected_plan`, one JSON object under the `kv_store` key `questions_gate_rejected_plans`, keyed by the name the system's questions are recorded under. The count is kept as it is; whether a system was left unanalysed is worked out when it is read. `CaseDB.get_unanalysed` returns the systems that have a rejected plan and no recorded question. An accepted plan's questions are recorded before its analyst runs, so a system that was analysed on a later attempt, or in a later run of the case, is no longer listed, and a follow-up plan that was rejected never lists its system. Three readers use it. Both report templates name the systems under **Systems Not Analysed**, directly below the executive summary, in the finalized report, `mulder report` and the partial report. `get_investigation_summary` returns them as `systems_not_analysed` (a key of its own, because the narrative gate turns `remaining_work` items into gaps for a remediation analyst). `mulder.questions.no_incident` is false while one is listed, so neither the summary tool nor a report says that no incident was found. The case can still pass `minimum_findings` on its resolved questions and be finalized.
- **Not gated.** An empty follow-up plan (`{"tasks": []}`, nothing more to run) reaches no analyst. Cross-system and narrative plans are not gated: their analyst is one session, which also runs when the planner produced no plan at all (#217).

When a gate fails, the orchestrator retries the phase with:
- The same turn limits as the original attempt
- Gap-specific instructions in single-mode retry prompts and in split-mode remediation sessions
- Up to 2 retries per phase (configurable)
- Consecutive failure tracking prevents indefinite silent auto-passes

### Investigation Questions and the No-Incident Outcome

The count-based gates assume something happened. A case where nothing did has a second, explicit way to pass, so it is not pushed to manufacture findings.

Each planner's `investigation_questions` are stored in the `investigation_questions` table, with the phase and system, just before the analyst runs. The orchestrator writes them through `ServerBridge.record_questions` with no LLM call and hands them to the analyst prefixed with their ids (`[q_1a2b3c4d] ...`); an analyst session continued after a context or turn limit is given them again. Analysts and the report role close a question with `resolve_question`:

| Resolution | Must name | Checked on the server |
|------------|-----------|-----------------------|
| `answered` | at least one finding of activity | it exists, is not `[NEGATIVE]` or `[COLLECT]`, every call it cites is a logged, successful call to something other than a findings tool (the check `submit_finding` makes, run again), and at least one of those calls is to a tool that extracts, searches or reads evidence |
| `ruled_out` | at least one `[NEGATIVE]` finding | the same checks |
| `undetermined` | a reason | the reason is not empty |

A finding may cite any successful call, bookkeeping included. Resting a question on it takes more: a finding that cites only calls that examine no evidence (`open_case`, `list_sources`, `get_investigation_summary`, `get_ioc_summary`, `get_bookmarks`, the audits, job polling and the like: `NO_EVIDENCE_TOOLS` in `mulder/questions.py`) is refused for `answered` and `ruled_out` alike, because nothing looked. Finding ids named alongside one that qualifies are ignored, and the response lists them with the reason. A cited call that is missing from the server's audit index is looked up in the audit log file before it is refused: the trusted case bridge and standalone clients can also append records.

A resolution holds only while one of the findings it names still exists and is still the right kind (`mulder/questions.py`). Deleting the finding, or re-titling a `[NEGATIVE]` one because the hypothesis turned out true, reopens the question. `deduplicate_findings` repoints questions from an absorbed finding to its survivor.

The gates then accept either path:

- `minimum_findings` passes on three non-negative findings, or when at least one question is recorded, none is open, and both coverage audits have been called. Its detail says which.
- The cross-system gate's finding and MITRE checks also pass when at least one question is recorded, none is open, and no finding of activity is of medium severity or above. The audits are not required here: only the narrative and report roles can run them.
- `timestamp_coverage`, `narrative_submitted`, `audit_tools_called` and `evidence_citation_coverage` are unchanged, so a clean case still has to cite at least three distinct sources across its findings, negative ones included.

A case with no recorded questions gets the same gate results and the same `get_investigation_summary` output as before questions were recorded.

The report lists every question with its resolution and the findings behind it. When the case passed on resolved questions (fewer than three findings of activity), none of its findings is medium or above, and at least one question was answered or ruled out, the executive summary states that no evidence of an incident was found in the evidence examined, then what was examined and what was not available. The "Examined" line counts sources the way the `evidence_citation_coverage` gate does (distinct evidence-bearing names, and how many of them a finding cites) and says how many of the tool calls went to tools that extract, search or read evidence. That figure includes failed calls, and the line says so: the audit summary counts calls by tool name, not by outcome. A case that passed on resolved questions but holds a medium or higher finding, or in which every question is undetermined, keeps the standard summary: the first has found something, and the second has not found that nothing happened.

What the server cannot check is whether an `undetermined` reason is honest, or whether a `[NEGATIVE]` finding's searches were adequate: it checks that a call to an evidence tool is cited, not what that call looked for or returned. The report shows every question with what its answer rests on, and every undetermined question with its reason, for that purpose.

## Tool Access Control

Tools self-declare which pipeline roles may invoke them via the `@tool_access` decorator (`src/mulder/server/tool_access.py`). At import time, `phases.py` calls `get_tools_for_role(Role.EXTRACT_EXECUTOR)` (and similar) to build allowlists dynamically, eliminating manual tool list maintenance.

### The `@tool_access` Decorator

```python
@mcp.tool()
@tool_access(EXECUTORS)
@audited_tool("run_volatility")
def run_volatility(...):
    ...
```

The `Role` flag enum covers every pipeline slot: `CATALOG`, `EXTRACT_PLANNER`, `EXTRACT_EXECUTOR`, `EXTRACT_ANALYST`, `CROSS_PLANNER`, etc. Convenience unions (`PLANNERS`, `EXECUTORS`, `ANALYSTS`, `ALL_ROLES`) simplify common patterns.

### Enforcement

In bundled Agent SDK sessions, `allowed_tools` auto-approves the role's tool calls and the Claude CLI applies `disallowed_tools` to remove off-role tools from the model's context. For example, an extraction executor sees its plan tools plus the control tools needed to open cases and manage jobs. The orchestrator also sets `MULDER_ALLOWED_TOOLS` for its child server. The `run_parallel` and `start_extraction_batch` dispatchers check it before invoking a tool on behalf of a session. Direct MCP calls to registered tools follow each tool's application-level validation. The variable governs those dispatchers only.

Claude Code's own built-in tools (`Read`, `Grep`, `Glob`, `Write`, `Edit`, `WebFetch`, `WebSearch`, `Task`, `Skill`, ... about thirty in the bundled CLI) are disabled wholesale with the SDK's `tools=[]` option (`--tools ""`), which removes every built-in while MCP tools stay loaded. This is set in `SessionExecutor._shared_options`, so it covers role sessions, continuation and remediation sessions, JSON repair and utility queries alike. Without it a model can read `/evidence` and the workspace with `Read`/`Grep`/`Glob`, write the workspace, or reach the network, all outside the audit log and the `evidence_refs` validation (issue #213). `Bash`/`Shell` remain on each phase's `disallowed_tools` list as belt and braces.

Three more checks keep the tool surface deterministic:

- Sessions run with `ENABLE_TOOL_SEARCH=false`, so the CLI never defers MCP tools behind its `ToolSearch` tool. The model sees the whole allowlist upfront.
- The CLI's `init` message reports each MCP server's status and the loaded tool names. If the mulder server is not `connected`, or an allowed tool is missing, the session is aborted before the model answers and respawned (three attempts, logged as "Session started without its tools"). Without this the CLI runs the turn with built-in tools only. The same message is checked for any tool name that does not start with `mcp__`; one present after `tools=[]` means the CLI's built-in handling drifted, and it is logged as a warning naming the tools.
- Mulder passes each query a strict MCP configuration. It uses the run's private loopback endpoint for the `mulder` entry and preserves additional trusted entries from the workspace `.mcp.json`. Queries with no Mulder tools receive no Mulder entry or grant. The grant applies to tool discovery, dispatch and job observation for that invocation.

An executor that finishes without a single tool call fails its attempt: the analyst is skipped and the phase's `max_retries` loop re-plans, instead of the analyst doing the extraction itself.

### The `@audited_tool` Decorator

The `@audited_tool` decorator (`src/mulder/server/helpers.py`) wraps MCP tool functions to automatically handle `tool_call_id` generation, execution timing, and audit log recording. This eliminates the boilerplate of manually generating IDs, measuring elapsed time, and calling `audit.log_tool_call()` in every tool function.

### Adding a New Tool

1. Define the function under `src/mulder/server/tools/`
2. Apply `@mcp.tool()` (MCPServer registration)
3. Apply `@tool_access(...)` with the appropriate role flags
4. Apply `@audited_tool("tool_name")` for audit logging
5. The tool automatically appears in the correct phase allowlists
6. Guidance for it goes in the prompt module for its kind of evidence, and a new source prefix or evidence type goes in `MODULES` (see [Prompt Assembly](#prompt-assembly) and [Adding a New MCP Tool](adding-tools.md#7-prompt-guidance-modules-and-the-signature-line))

### Tool Response Truncation

Write tools (extractors, composite analyses) return only metadata plus a 500-character content preview in their MCP response. The `tool_response()` helper enforces this truncation whenever a `source` argument is provided, returning only `source_name`, `windows_indexed`, `line_count`, and a `content_preview` (first 500 chars). Full output is persisted to the database and accessible via `search` (FTS5) or `get_raw_output`. This keeps agent context windows focused on reasoning rather than raw forensic output.

### Composite Tool Indexing

All composite analysis tools (`find_persistence_mechanisms`, `correlate_across_sources`, etc.) persist their results to the database as searchable sources. This means composite output can be queried, correlated, and cited by later phases without requiring the original agent context.

## Database Schema

Each investigation case uses a dedicated SQLite database with WAL mode for concurrent reads and a serialized write queue for thread safety.

```mermaid
erDiagram
    caseMetadata {
        text case_id PK
        text ingested_at
        text evidence_root
        text extractor_versions
        text narrative
    }

    sources {
        int source_id PK
        text case_id FK
        text source_name
        text source_path
        text source_hash
        text extractor
        int line_count
        text ingested_at
        text windows_hash
    }

    windows {
        int window_id PK
        int source_id FK
        int line_start
        int line_end
        text event_time
        text raw_text
    }

    windowsFts {
        text raw_text
    }

    findings {
        text finding_id PK
        text case_id
        text title
        text description
        text severity
        text confidence
        text evidence_refs
        text sources
        text mitre_attack_ids
        text event_time_start
        text event_time_end
        text submitted_at
    }

    evidenceRegistry {
        int id PK
        text file_path
        text sha256
        int size_bytes
        text registered_at
    }

    bookmarks {
        int id PK
        int window_id FK
        text source_name
        text note
        text created_at
    }

    progress {
        int id PK
        text system_name
        text tools_completed
        text questions_addressed
        text notes
        text recorded_at
    }

    kvStore {
        text key PK
        text value
        text updated_at
    }

    logEvents {
        int event_id PK
        text log_table
        int source_id FK
        int line
        text event_time
        text actor
        text src_ip
        text action
        text target
        text status
        text user_agent
        text session_id
        int bytes
        text extra
    }

    logTables {
        int source_id PK
        text log_table PK
        int complete
        int nested
        int row_count
        int rows_no_time
        int rows_unparsed
        text first_time
        text last_time
        text field_counts
    }

    investigationQuestions {
        text question_id PK
        text phase
        text system
        text question
        text resolution
        text finding_ids
        text reason
        text recorded_at
    }

    caseMetadata ||--o{ sources : "has"
    sources ||--o{ windows : "contains"
    windows ||--|| windowsFts : "indexed by"
    windows ||--o{ bookmarks : "flagged by"
    sources ||--o{ logEvents : "also loaded as"
    sources ||--o{ logTables : "ingest record"
```

### Key Tables

- **case_metadata**: One row per case with evidence root path, extractor versions, and the investigation narrative (set via `submit_narrative`)
- **sources**: One row per ingested evidence source (a Volatility plugin output, an FLS listing, etc.). The `windows_hash` column stores a BLAKE2b digest of all window content for integrity verification (BLAKE2b is used for window-content integrity, chosen for speed on large payloads; SHA-256 is used for evidence chain-of-custody, chosen for standard forensic interoperability).
- **windows**: Character-budget chunks (4,096 chars each) from extractor output. The primary unit of searchable evidence.
- **windows_fts**: FTS5 virtual table mirroring `windows.raw_text` for full-text keyword search
- **findings**: Agent-submitted investigation findings with severity, confidence, MITRE ATT&CK IDs, timestamps, and evidence references
- **evidence_registry**: SHA-256 chain-of-custody records for original evidence files
- **bookmarks**: Agent-flagged windows of interest for later review
- **progress**: Per-system records of tools executed and questions addressed
- **log_events**: One normalised row per log event, for logs an extractor loads through `mulder.logtable.ingest` as well as indexing as text. `event_time` is fixed-width UTC (`YYYY-MM-DDTHH:MM:SSZ`), `source_id` and `line` point back at the indexed text, and `extra` is a JSON object of further fields. Indexed on `(log_table, event_time)`. Read only through `log_top`, `log_histogram` and `log_rows`, which bind every value and never take SQL
- **log_tables**: One row per ingest (a source and the table it fed): how many rows were stored, how many had no usable time, how many records could not be parsed, the time range, which fields have values, whether the ingest completed, and whether it read its path recursively (`nested`: only such ingests cover or replace one another by path). `verify_evidence_integrity` does not cover `log_events`: it re-hashes the text windows, including each indexed `logtable.*` query result, but there is no hash of the rows a count is computed from
- **kv_store**: General-purpose key-value persistence for cross-tool state sharing. Stores TSK partition offsets (`tsk_partition_offset:<image>`), EVTX extraction directory paths, and other data that must survive server restarts and context compaction. Also holds the role sessions that were cut short (`cut_short_sessions`, see [Cut-Short Sessions](#cut-short-sessions)) and the plans rejected at the questions gate, counted by system (`questions_gate_rejected_plans`)
- **investigation_questions**: The questions each planner asked, with phase and system, and how each was resolved (`answered`, `ruled_out`, `undetermined`, or NULL while open) with the finding ids or reason behind it. Written by the orchestrator, resolved by `resolve_question`

### Write Safety

SQLite does not support concurrent writers. Mulder serializes all writes through a `_WriteQueue`: a dedicated daemon thread that drains a queue of write callables. Worker threads submit operations and block until completion. This eliminates `SQLITE_BUSY` errors entirely.

Read operations bypass the queue since WAL mode allows concurrent readers.

## Rich Live Dashboard

The orchestrator displays a real-time terminal dashboard using Rich's Live display:

```
+----------------------------------------- Mulder ------------------------------------------+
| [3/7] Phase 2: Deep Extraction: HOST01                                                    |
| claude-opus-4-6 | max turns: 75                                                          |
| Tools: 47          Findings: 5          Tokens: 1.2M          20.1K/min                   |
| CPU: 45%           MEM: 6.2/16 GB (39%)   12:34                                          |
|   opus-4-6         890K in / 312K out     1.2M                                            |
|   haiku-4-5        15K in / 3K out        18K                                             |
+-------------------------------------------------------------------------------------------+
| ==========================================================                                |
|   [3/7] Phase 2: Deep Extraction: HOST01                                                  |
|   Model: claude-opus-4-6 | Max turns: 75                                                 |
|   > run_volatility_batch                                                                  |
|   > run_evtx_parser                                                                       |
|   [HIGH] Persistence Mechanism Detected                                                   |
|   > search                                                                                |
|   PASS  Phase 2: Deep Extraction: HOST01 (42 turns)                                      |
+-------------------------------------------------------------------------------------------+
```

The dashboard has two panels:
- **Stats header**: Current phase, tool count, finding count, token usage (total and per-model), throughput, system resources, elapsed time, and with `--max-tokens` the tokens counted against the budget
- **Scrolling log**: Assistant reasoning, tool calls, findings (color-coded by severity), gate results

## Evidence Classification and Extractor Framework

The `EvidenceClassifier` scans evidence directories and categorizes files by type:

| Evidence Type | Extensions / Indicators | Primary Tools |
|---------------|------------------------|---------------|
| Memory dump | `.mem`, `.vmem`, `.dmp`; `.raw`, `.001` without a disk signature | Volatility 3, YARA |
| Disk image | `.e01`, `.dd`, `.vmdk`, `.vhd`, `.img`; `.raw`, `.001` with a disk signature | Sleuthkit, Plaso, bulk_extractor |
| Windows event log | `.evtx` | python-evtx, Hayabusa, Chainsaw |
| Network capture | `.pcap`, `.pcapng` | tshark, tcpflow, Zeek, Suricata |
| NetFlow capture | `nfcapd.*` files with the nfdump file magic (see [netflow.md](netflow.md)) | nfdump |
| Binary / executable | `.exe`, `.dll`, `.elf`, `.so` | CAPA, FLOSS, radare2, Detect-It-Easy (optional, not bundled) |
| Office document | `.doc`, `.docx`, `.xls`, `.ppt` | oletools |
| PDF document | `.pdf` | Didier Stevens PDF tools |
| Email archive | `.pst`, `.ost` | pst-utils / libpst |
| Cloud audit log | `.json`, `.jsonl`, `.ndjson` with audit-log keys (GitHub, GCP, AWS, Microsoft 365, Entra ID); `.csv` with an `AuditData` column (Microsoft 365) | Zircolite (Sigma), log tables |
| Phone dump (Android) | Android directory structures | MVT, ALEAPP |
| Phone dump (iOS) | iOS directory structures | MVT, iLEAPP |
| Linux logs | `/var/log/*`, journal files | Zircolite, native parsing |
| Loose logs | `.log`, `.txt` and rotated `.log.N` files, Suricata and Zeek JSON, a directory named `log` or `logs` or under `var/log`, outside a triage collection | `run_loose_logs` (native parsers; Zircolite for the web server Sigma rules) |
| ESXi support bundle | a directory with `commands/`, `etc/vmware` and `var/run/log` or `var/log` | `run_loose_logs` |
| Archive | `.zip`, `.7z`, `.tar`, `.gz` | Internal extraction |
| Triage collection | A directory laid out as KAPE target output, a Velociraptor offline collection or UAC output, or a Windows volume directory | The disk artifact tools on the directory, `index_triage_collection` |
| Linux file tree (a triage collection) | A directory that holds `etc/passwd` and is not an ESXi support bundle | `run_linux_persistence`, `run_plaso` with `linux_logs` (its `var/log` included), `index_app_files` |

`.raw` and `.001` are written by disk imagers and memory acquisition tools
alike, so their first bytes decide: a partition table, filesystem, BitLocker,
LVM, LUKS or optical volume signature makes a disk image. A plain physical-memory
dump has no header, so without such a signature they are memory dumps.

Each extractor normalizes output into `WindowRow` objects (source_id, line_start, line_end, event_time, raw_text) for uniform database storage and FTS indexing.

## Disk Image Extraction Strategy

### TSK-First Extraction

All disk tools use TSK `icat` as the primary extraction method for retrieving files from disk images. FUSE mounting (`ewfmount`, `guestmount`) is only attempted as a fallback when `icat` fails. This approach is more reliable across image formats and eliminates the need for `--privileged` containers in many cases.

The extraction flow:

1. **Primary**: `icat -o <offset> <image> <inode>` extracts the file directly from the image
2. **Fallback**: If `icat` fails (e.g., corrupted filesystem entries), attempt FUSE mount and filesystem-level access

### E01 Multi-Segment Support

TSK reads E01 (EnCase) evidence files directly without requiring FUSE mounting. Multi-segment E01 files (`.E01`, `.E02`, etc.) are handled natively by passing the first segment path to TSK commands. This eliminates the `ewfmount` dependency for most disk analysis operations.

### Multi-Partition Support

When `run_fls` is invoked on a disk image, it automatically detects and analyzes all NTFS partitions above 100 MB (approximately 204,800 sectors). The `_parse_all_partitions` function filters the `mmls` output and returns data partitions sorted by size descending.

For single-partition tools that need a sector offset, `_parse_partition_offset` selects the largest NTFS partition rather than the first one encountered. This prevents analysis from targeting a small recovery or system-reserved partition when a large data partition exists.

### Partition Offset Persistence

Resolved partition offsets are stored in the database `kv_store` table under the key prefix `tsk_partition_offset:<image_path>`. This allows tools invoked later in the pipeline (e.g., `extract_file_by_inode`, `index_evtx_file`) to retrieve the correct offset without re-running `mmls`. The kv_store pattern is also used for EVTX extraction directory paths that must survive server restarts and context compaction.

### Directories as Evidence Roots

A tool that reads a file out of a disk image finds it in the `fls` listing and reads its inode with `icat`. A directory can answer both, so the same tools accept one where they accept an image (`src/mulder/dirroot.py`):

- `dir_root(path)` returns the directory's files as `(original path, stored path)` pairs and renders them as `fls -r -p` rows. The inode of a row is its position; `$MFT`, when present, is row 0, which is the record `run_mft_parser` asks for.
- `icat(image_path, offset, inode)` is the one place a file is read: the `icat` binary for an image, the stored file for a directory. Callers copy the bytes to a temporary directory exactly as they do for an image, so no parser is ever pointed at the evidence itself.
- `_collect_fls_chunks` returns the directory's listing for a directory and leaves directory listings out when the target is an image, because their inode column holds row numbers.

The pairs are what make this general. For a plain directory the two paths are the same. For a triage collection the layout decides: KAPE stores `$UsnJrnl:$J` as `$Extend/$J`, Velociraptor percent-encodes names and splits one drive across accessor directories, UAC keeps the files under `[root]`. `detect_collection` recognises the layout, the host name the collection states, and its volumes; files of a second volume are listed under its label. Rows are ordered as `fls` orders them (by directory, names compared without case) with the system volume first, because several tools read the first file that matches: `Windows/...` must come before `Windows.old/...` and before a shadow copy.

Evidence is hostile, so the walk never follows a symlink (a root that is one is refused), lists only regular files, is capped at 200,000 entries (breadth-first across the volumes, so a cut listing keeps the top of each), and prints control characters in names as `^` so that a file name cannot forge a listing row. A decoded name is a label only: the file that is opened is the one the walk found, with `O_NOFOLLOW`.

A triage collection has no unallocated space and no deleted files. `mount_disk_image` refuses a directory, `run_mactime` works only on the body file a UAC collection carries, and `triage.summary` records which artifact kinds were and were not collected so that absence is reported as "not collected".

### Linux Volumes Sleuth Kit Cannot Read

Sleuth Kit 4.11 has no LVM and no XFS support, so on the usual Linux server image `fls` fails or lists only `/boot`. dfVFS reads both, and plaso's command-line tools are built on it. Mulder drives those tools and never imports plaso: on SIFT it lives in its own virtualenv.

- `linuxvol.scan(image)` reads the first sectors at offset 0 and at every `mmls` row through `img_cat` (which opens EWF and raw alike) and recognises an LVM2 label, XFS, LUKS and btrfs, and beside them the file systems Sleuth Kit reads by itself (NTFS, exFAT, FAT, ext). For LVM it reads the metadata text for the volume group's name and its number of physical volumes. `probe` gives the volumes and `route` what follows from the whole disk: `export` (the Linux export stands in for the Sleuth Kit tools), `also` (NTFS or exFAT beside the Linux volume: both are planned), `rest` (nothing reads the volume, Sleuth Kit reads the rest) or `none`. The classifier's manifest, the planner context, the coverage audit and `run_fls`'s error all use them, so an image is routed by what it holds and not by whether `fls` happened to fail.
- `export_linux_files` runs `log2timeline --parsers filestat --hashers none --skip_compressed_streams`, which stats every file and reads none, then `psort -o json_line`: the one output that keeps names exact and carries the path specification saying which volume a file is on (`/p5` then `/lvm1`). A directory or link carries none and takes the volume of the nearest directory whose files are all on one volume. An event whose path specification is the image file itself means plaso found no volume and is not an entry. Both tools exit 0 on an image they read, so a non-zero exit is a failure whatever was written: `psort` out of temporary space leaves the older part of the events, and that is never indexed as a listing. The result is `linux.filelist`. It is not a `tsk.filelist`, because the image tools hand a `tsk.filelist` inode to `icat`.
- plaso stops at a LUKS partition it has no key for. `linuxvol.unencrypted_partitions` names the other partitions as dfVFS numbers them (a DOS table by table and slot, any other in table order), and the run is repeated on those; `run_plaso` does the same.
- A directory dfVFS cannot read to the end (one name that is not valid UTF-8) is a warning to `log2timeline`, which lists what it reached of it; `pinfo --sections warnings` names the directory and the result carries it as `listing_incomplete`. `image_export` stops for good at such a directory, so a failed run is repeated in halves until what is missing is the files of one directory.
- The files to export are chosen from the listing, so sizes are known before anything is written and exclusions are exact. `image_export` merges the volumes it is given into one tree and skips the second file of a path, so it runs once per volume with a filter file of exact paths, each volume into its mount point under the export's root. Where the root volume and a volume mounted on it hold a file of the same path, the mounted volume's is exported and the other named, also when the mounted volume's is left out for its size. The copies get their names and modification times back afterwards, since `image_export` stores some characters as `_`, and whatever else a run wrote is removed: the tree holds the files the result names and nothing else.
- The export is an ordinary Linux file tree, a [directory root](#directories-as-evidence-roots) of layout `linux`, at `export_dir(extraction directory, image)`: `<extraction directory>/.linux-exports/<image name>-<digest>/files`, a function of the image's resolved path, so the planner context names it in the plan that creates it. The listing and the record of the export sit beside `files/`, and files exported later through `paths` go to `requested/<digest of the request>/`, so the tree is never changed after its `tsk.filelist` is indexed. `.linux-exports` is hidden and the classifier enters no hidden directory, so an export is never reported as evidence and no code recognises one by a file inside it; the planner context leaves that directory out when it looks for archives and dumps.

A directory with `etc/passwd` is layout `linux`, one triage collection. `Collection.linux` is what the planner context checks before naming the Linux tools for a collection.

The image tools read a disk image through its own `tsk.filelist` sources (`_collect_fls_chunks` matches `source_path`), since every image of a case is indexed under the same source names; an image with no listing of its own is listed inline.

### Registry Hive Parsing

The `run_registry_parser` tool extracts and parses both system hives (SYSTEM, SOFTWARE, SAM, SECURITY) and per-user hives (NTUSER.DAT, UsrClass.dat). System hives are located in `Windows\System32\config`. Per-user hives are discovered from user profile directories in both XP-era (`Documents and Settings\*`) and modern (`Users\*`) layouts.

User hives are parsed with targeted RegRipper plugins (userassist, recentdocs, typedurls, mru, etc.) and indexed as `registry.ntuser.<username>` and `registry.usrclass.<username>`. Each user's hive is parsed independently with isolated error handling so that a corrupted hive for one user does not prevent parsing of others.

## Docker Deployment Architecture

```mermaid
flowchart TB
    subgraph host [Host System]
        evidenceDir["/path/to/evidence"]
        casesDir["~/mulder-cases"]
        creds["API credentials"]
    end

    subgraph container [Container (ubuntu:22.04)]
        subgraph runtime [Runtime Layer]
            entrypoint["entrypoint.sh\n(credential setup, permission fixups)"]
            mulderUser["mulder user (non-root)"]
        end

        subgraph app [Application Layer]
            mulderCLI["mulder CLI"]
            orchestrator2["Orchestrator"]
            agentSDK2["Agent SDK (Session Runtime)"]
            mcpServer2["MCP Server (MCPServer)"]
        end

        subgraph tools [Forensic Tools Layer]
            python312["Python 3.12"]
            node22["Node.js 22"]
            forensicBins["vol3, fls, plaso, hayabusa,\nyara, bulk_extractor, EZ tools,\nradare2, clamav, mvt, ..."]
            symbolTables["Volatility symbols\n(Windows + Linux)"]
            yaraRules["YARA rules\n(signature-base)"]
            attackData["MITRE ATT&CK STIX data"]
        end
    end

    evidenceDir -->|":ro mount"| mulderCLI
    casesDir -->|"mount"| mcpServer2
    creds -->|"env vars"| entrypoint
    entrypoint --> mulderUser
    mulderUser --> mulderCLI
```

For disk operations that mount filesystems, the container needs FUSE access for `ewfmount`, `guestmount`, and the `xmount` + `ntfs-3g`/`fuse2fs` stack used by `mount_disk_image()`. See [Docker options for FUSE](usage-guide.md#fuse-for-disk-operations). These user-space mounts run as the unprivileged `mulder` user and need no loop devices.

## Evidence Reference Validation

The `submit_finding` tool performs server-side evidence-ref validation: every `tool_call_id` cited in a finding's `evidence_refs` is verified against the append-only audit log. Findings that reference non-existent tool invocations are rejected, preventing hallucinated evidence citations.

### Global Consistency Analysis

Before the alternative narrative phase, the orchestrator builds a dedup index from all findings, grouping them by shared IOCs (IPs, file paths, process names) extracted via regex to identify per-host duplicates of the same artifact. This consistency analysis is prepended to the narrative phase prompt so the agent acts on code-discovered clusters rather than re-deriving them from raw text.

### Enrichment Tools

Several enrichment tools are available for agents to call during relevant phases. These are exposed through tool access control and referenced in phase prompts, but do not run automatically at phase boundaries:

- **TI enrichment** (cross-system phase): The `enrich_iocs` tool queries public threat intelligence sources for context on extracted indicators (IPs, domains, file hashes), annotating findings with reputation data and known campaign associations.
- **Evidence gap detection** (narrative phase): The `audit_evidence_coverage` and `audit_tool_coverage` tools identify artifact types that were present but not examined, coverage blind spots, and systems with incomplete extraction. Gap reports are surfaced to the narrative planner and extraction analyst for remediation. The narrative analyst is the primary owner of these audits; the report role may run them as a fallback when readiness reports them missing.
- **Finding deduplication** (narrative phase): The `deduplicate_findings` tool merges duplicate findings that describe the same artifact observed on multiple hosts, consolidating evidence references while preserving source attribution.

## Security Model

### Bundled Sessions and Standalone Clients

Bundled agent sessions disable Claude Code built-ins such as Bash, Read, Edit, and WebFetch using the SDK's `tools=[]` and filter the MCP tools each role sees through the [tool access controls](#tool-access-control).

Standalone `mulder serve` exposes its registered tools to the connected MCP client. The client controls its own model and tool approvals. Trust that client with the files and writes available to Mulder's process. Tools can read accessible files, write case data and tool-specific outputs, and execute configured forensic helpers as the server user. Some tools check paths against the case, while `scan_evidence` resolves paths supplied by the caller on the server filesystem. There is no general evidence-root sandbox. Use service-account filesystem permissions and read-only evidence mounts with a dedicated writable case directory. Case auditing records application events, with some records requiring an active case.

### Transport and Network Access

The default stdio server starts without model-provider credentials. The connected client controls the data it sends to its own model, and invoked enrichment tools may send indicator data to external services.

For native HTTP, run `mulder serve --transport streamable-http` and connect to `http://127.0.0.1:8000/mcp`. With a nonempty `MULDER_HTTP_TOKEN`, clients send `Authorization: Bearer <token>` on every request. Without a token, any reachable client can call the tools and the server logs a warning. Bearer authentication gates access to the tools. Clients of the same server process share its active case and have no per-user tool or case isolation. Plain HTTP supplies no transport encryption. The HTTP-only `--host` flag defaults to loopback. Non-loopback binds disable the SDK's default DNS-rebinding protection.

### Read-Only SQLite Authorizer

The `query_sqlite_from_image` tool allows SQL queries against SQLite databases found in evidence. A custom authorizer callback restricts the connection to read-only operations, blocking `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `ATTACH`, `DETACH`, `CREATE`, and `load_extension` at the SQLite engine level.

### Evidence Reference Validation

When the agent calls `submit_finding`, every entry in `evidence_refs` is validated against the audit log's set of recorded `tool_call_id` values. If any reference does not match a real tool invocation, the finding is rejected. This prevents hallucinated evidence citations.

### Path Traversal Protection

`read_evidence_file` and `list_directory` validate that requested paths resolve to allowed roots using `Path.resolve()` for symlink canonicalization. Archive extraction filters check for Zip Slip and tar traversal. The `run_radare2` tool enables radare2's sandbox for its command batch.

Case IDs are validated as a single path segment without separators or control
characters before opening a case database. Explicit archive destinations must
resolve under the open case's `<db-dir>/extracted/<case_id>` (or `<db-dir>/extracted`
when no case is open), including when symlinks are present.

### FTS5 Query Sanitization

Full-text search queries are sanitized before execution. Special characters with FTS5 syntax meaning are escaped, and pipe-separated terms (common LLM mistakes) are converted to proper `OR` operators.

### Server Identity and Paths

The full-image entrypoint handles credential copying and ownership fixups before running the requested command as the `mulder` user via `gosu`. Use `docker exec -u mulder` for investigations in an existing container. The full image uses `MULDER_ASSET_ROOT=/opt` for forensic assets, `MULDER_CWD=/mulder-investigation` for the investigation workspace, and `MULDER_YARA_RULES=/rules/yara` for custom rules. See [Docker mounts](usage-guide.md#volume-mounts).

Native tools use the service account's executable `PATH` and configured helper and asset paths. See [native dependencies and setup](usage-guide.md#native-install) and [ALEAPP and iLEAPP dependencies](usage-guide.md#aleapp-and-ileapp-dependencies). Set `MULDER_DB_DIR` or pass `serve --db-dir` to choose a writable case directory.

## Per-Model Token Tracking

The orchestrator uses a planner/executor/analyst role system for model assignment. Each role maps to a CLI flag with built-in defaults:

| CLI Flag | Role | Default Model | Effort | Responsibility |
|----------|------|--------------|--------|----------------|
| `--planner-model` | Planner | `claude-opus-4-6` | `--effort` (`max`) | Decides what tools to run, produces execution plans |
| `--executor-model` | Executor | `claude-haiku-4-5` | `--executor-effort` (`low`) | Calls tools mechanically, manages waits and retries |
| `--analyst-model` | Analyst | `claude-opus-4-6` | `--effort` (`max`) | Queries indexed data, reasons about evidence, submits findings |
| `--model` | Fallback | None | | Sets all roles when per-role flags are not specified |

Single-mode phases map to roles: catalog uses the planner model, report uses the analyst model. Per-phase overrides can be specified in a YAML config file via `--config`.

Effort follows the role, not the model. Planner and analyst sessions (including the planner's plan-from-notes follow-up and analyst remediation) and the single-mode catalog and report sessions run at `--effort`. Executor sessions in all three split phases, their continuations, and the plan JSON-repair session, which runs on the executor model, run at `--executor-effort` (`MULDER_EXECUTOR_EFFORT`). Utility queries always run at `low`. `RoleRunner` passes the executor level to `SessionExecutor.execute` per session, the same way it passes the model. With `--executor-effort` equal to `--effort`, every role session gets one level, which is what mulder did before the executor had its own. The `--config` file does not set effort. The default executor model, Claude Haiku 4.5, has no effort control and Claude Code sends no effort level for it, so `--executor-effort` only matters when `--model` or `--executor-model` puts a model with effort control in the executor role.

All roles inherit from `--model` if they have no individual override. Mulder passes model IDs to the SDK as specified. Use the model or inference profile IDs available for your provider and region. See the [Vertex AI](usage-guide.md#using-google-cloud-vertex-ai) and [Amazon Bedrock](usage-guide.md#using-amazon-bedrock) examples.

For auto-generated LiteLLM configurations, the public `ollama/<model>` name is
preserved while the internal provider route uses `ollama_chat/<model>`, whose
native chat API carries structured streaming tool calls. Custom proxy YAML is
used as supplied.

`--no-thinking` applies to both phase and utility sessions. It sends the SDK's
explicit disabled-thinking configuration and omits effort settings; without
the flag, existing thinking defaults and effort settings are preserved.
`--show-cli-stderr` independently enables subprocess diagnostics in the dashboard
and `orchestrator.log`, with per-query labels and ANSI controls stripped. CLI
stderr stays suppressed by default.

## Audit and Provenance

Each case has an append-only JSONL application audit file (`{case_id}.audit.jsonl`) that records events associated with that case:

1. **tool_call** records include `tool_call_id`, parameters, BLAKE2b hash of output, timestamp, duration, and optional `batch_id`
2. **ingestion**: Each source extraction with source path, hash, extractor name, window count, and duration
3. **finding**: Each finding submission with finding ID and evidence references

### Provenance Chain

A finding can be traced back to original evidence through:
1. `evidence_refs` tool call IDs cited by the finding
2. Tool call parameters (containing source names)
3. `sources` table (original file paths and SHA-256 hashes)
4. `evidence_registry` table (chain-of-custody SHA-256 records)

## Cross-Source Correlation

The `Correlator` class performs time-bounded joins across evidence sources. Given a time range, it queries the `windows` table for events from all sources and returns them grouped by source name. This enables the agent to answer "at timestamp T, what did each artifact type observe?" by correlating memory analysis, disk timeline, event logs, and network captures.

## Report Generation

The `ReportRenderer` uses Jinja2 templates to produce Markdown and HTML reports:

1. Aggregate findings sorted by severity
2. Extract IOCs from descriptions using regex patterns
3. Build MITRE ATT&CK tactic rollups from technique IDs
4. Convert finding descriptions from markdown to HTML
5. Generate executive summary from severity distribution
6. Render template with all case data, narrative, findings, audit metrics, and source listings
7. List each recorded investigation question with its resolution and the findings behind it, and replace the executive summary with the no-incident statement when the case qualifies (see [Investigation Questions and the No-Incident Outcome](#investigation-questions-and-the-no-incident-outcome))

### Output Formats

- **Markdown** (`{case_id}.report.md`): Plain-text report for version control and review
- **HTML** (`{case_id}.report.html`): Self-contained styled page with dark/light theme toggle, sidebar navigation, per-model token usage breakdown, and collapsible source window samples

IOC export (STIX 2.1, CSV) and ATT&CK Navigator layer generation are separate CLI commands (`mulder export-iocs`, `mulder export-navigator`), not part of the `ReportRenderer` flow.

### Partial Report

`finalize_report` is the only thing that writes a report during a run, and it refuses until every readiness gate passes. A run that ends early would otherwise leave its findings in the database and nothing to read. `mulder investigate` therefore ends every unsuccessful run (a failed gate, a fatal error, an interruption, or an unexpected exception) by calling `write_fallback_report` (`orchestrator/fallback.py`). Ctrl-C and SIGTERM request cancellation of the investigation. The orchestrator fences the private MCP listener before waiting for its Claude streams to close. The server can finish admitted work within its ten-second drain window before process-group termination. The orchestrator reaps the server and reconciles its extraction scopes before rendering partial output.

For a running investigation container, use `docker stop --time 45 <container>` to allow time for SDK subprocess cleanup, job reconciliation, and the partial export. Docker's default grace period can expire during that sequence. Allow more time when rendering a large case.

Managed FUSE helpers run in the tool server's process group. A mounted view remains usable until its normal unmount or the end of the investigation. On Linux, the surviving owner detaches registered mounts that still match their kernel identities, in reverse mount order. If both owners are hard-killed, or a helper mounts before its identity can be registered, a disconnected mount can remain. After verifying that the exact paths belong to the stopped run, detach the filesystem mount and then its backing mount with `fusermount -u -z <mountpoint>`.

It renders through `write_case_report` (`report/case_report.py`), the function behind `mulder report`, with no gates. It passes an `incomplete` notice that both templates show as a banner: the phase the run stopped in, why, and the phases and systems not completed. The orchestrator records those as it goes (`Orchestrator.result`, `current_phase`, `systems_done`). After a failed gate the reason also quotes the last session's query error, if it had one (`SessionExecutor.last_query_error`), because a gate names only the symptom of a rejected request.

The report gate and fallback verify the same durable success record. The case
database tracks finalization attempts by investigation run, the saved case
revision, the audited log prefix, and the hashes of emitted artifacts. A
finalization for an earlier run or revision cannot satisfy this run's gate.
If the latest export has missing or changed files, the gate can use an
earlier verified finalization for the same run and revision.
The fallback exports only when there is a database with at least one source
or finding and no matching finalization for the run. Each finalization,
partial export, and offline export uses a separate directory, so previous
reports remain available. Offline rendering reports the observed lifecycle
without performing finalization.
An interrupted process may leave files after publication and before the
database records success. The exported files identify the attempt and
direct the reader to verify its success record and file digests.

Narratives record the findings revision at submission. The renderer uses
structured finding values for status placeholders and flags stale prose.
Deterministic checks cover explicit finding status declarations after
structured status substitution. Free-form
claims and case-level impact still require review. The self-contained HTML
includes raw evidence excerpts and should be handled as evidence.

## Investigation Quality

The pipeline incorporates several quality mechanisms that improve finding accuracy and coverage:

- **Validation-before-confirmation**: YARA and malfind results include tool caveats in responses (e.g., packed binaries flagging as suspicious without being malicious). Agents must corroborate before elevating to confirmed findings.
- **Behavioral context synthesis**: Extraction prompts gather user behavior context (location, network environment, usage patterns) to distinguish adversary artifacts from benign user activity.
- **Anti-evasion awareness**: Counter-analysis prompts explicitly instruct the agent to consider anti-forensic techniques (timestomping, log clearing, process injection) when evaluating findings.
- **Cross-platform prompts**: Extraction and analysis prompts are generalized across operating systems rather than assuming Windows-first.
- **Executor tool list from the allowlist**: Each split-phase planner prompt ends with an `EXECUTOR TOOLS` section rendered at prompt-build time from the phase's executor role allowlist (`executor_tools_section` in `roles.py`, control tools such as `open_case` and batch management excluded). The planner cannot be told about a tool the executor may not call; `tests/test_planner_role_drift.py` guards the hand-written prose the same way. The tools the planner's instructions name also get a signature line there (see [Prompt Assembly](#prompt-assembly)).
- **Artifact awareness**: The extraction planner prompt includes an artifact awareness layer that maps evidence characteristics to targeted tool usage. When a Windows disk image is detected, the planner schedules `query_registry_value` for system metadata and NTUSER.DAT parsing for user artifacts. When execution artifacts (ShimCache, Prefetch) reveal communication or networking tools, the planner adds `index_app_files` tasks for their config directories. When packet capture tools appear in execution history, the planner includes `analyze_disk_pcaps`. The analyst prompt includes complementary guidance for hunting through indexed application files when execution artifacts indicate relevant tools were used.
- **Auto companion EVTX indexing**: When `index_evtx_file` is called on a Security log, it automatically indexes System.evtx and PowerShell operational logs from the same extraction directory (if present and not already indexed), ensuring persistence and execution coverage without requiring explicit agent calls.
- **IOC enrichment display**: Reports include enrichment annotations from threat intelligence lookups alongside IOC tables.
- **Skip redundant extraction**: Tools check whether their output sources already exist in the database before running, preventing duplicate work during retries or follow-up cycles.

## Limitations and Known Considerations

- **Accuracy:** Findings are classified as "confirmed" or "inference". The system does not guarantee zero false positives. The alternative narrative phase challenges findings but does not eliminate all confabulation risk.
- **Evidence admissibility:** Reports are intended as investigative aids. Chain-of-custody records (SHA-256 hashes, append-only audit logs) do not guarantee legal admissibility.
- **LLM failure modes:** The model may misinterpret benign artifacts as malicious. Evidence-ref validation prevents fabricated citations but not incorrect interpretations. The planner/analyst split mitigates this by separating tool execution from reasoning.
- **Adversarial evidence:** Attackers aware of AI analysis could craft evidence to mislead the model. The adversarial evidence warning in system prompts mitigates but does not eliminate this risk.
