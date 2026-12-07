<p align="right">
  <a href="https://buymeacoffee.com/calebevans"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-black.png" alt="Buy Me a Coffee" height="36"></a>
</p>

<h1 align="center">mulder</h1>

<p align="center">
  <a href="https://pypi.org/project/mulder-dfir/"><img src="https://img.shields.io/pypi/v/mulder-dfir?color=7E3FB2" alt="mulder-dfir on PyPI"></a>
  <a href="https://github.com/calebevans/mulder/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  🏆 <strong>1st Place</strong> · <a href="https://www.sans.org/press/announcements/sans-names-the-five-winners-of-find-evil-2026">SANS Institute Find Evil Hackathon 2026</a>
</p>

mulder is an MCP server for examining disk images, memory dumps, packet captures, and event logs.

The tools run locally. They can catalog an evidence directory, correlate Windows logons with process activity, and extract DNS queries from packet captures. Each case has a searchable SQLite database and an audit log of tool calls.

## Use as an MCP server

The [mulder MCP image](https://github.com/calebevans/mulder/pkgs/container/mulder-mcp) runs on Linux AMD64 and ARM64. Use an MCP client that supports local stdio servers and a Docker Engine that supports `bind-recursive=disabled`. The configuration below uses the signed `1.6.4` image index pinned in the [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.calebevans%2Fmulder/versions/1.6.4).

### 1. Prepare evidence and case directories

Create or select two directories on the Docker daemon host. Use absolute paths. Neither directory can contain the other, including through symlinks. Paths may contain spaces. Choose paths without commas or double quotes.

- **Evidence** mounts read-only at `/evidence`. The container user (`1000:1000`) needs permission to traverse the directory and read its files. Docker excludes nested mounts. To examine one, mount it directly or copy its files into the evidence directory.
- **Cases** mounts at `/home/mulder/.mulder/cases`. Case data persists across restarts. The same user needs write and traverse access to the directory and write access to existing case files and SQLite sidecars. On Linux with standard UID mapping, `sudo install -d -m 0700 -o 1000 -g 1000 /absolute/cases` creates a new case directory with those permissions.

For a first scan, the [sample capture walkthrough](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#open-your-first-case) creates both directories and a `smoke.pcap` file containing one DNS query. Check the case directory permissions before starting the container.

### 2. Connect your client

Replace `/absolute/evidence` and `/absolute/cases` with your host paths. Add the entry below to your client's `mcpServers` configuration. If the client has separate fields, use `docker` as the command and enter the arguments in the order shown.

```json
{
  "mcpServers": {
    "mulder": {
      "type": "stdio",
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "--mount", "type=bind,source=/absolute/cases,target=/home/mulder/.mulder/cases",
        "--mount", "type=bind,source=/absolute/evidence,target=/evidence,readonly,bind-recursive=disabled",
        "ghcr.io/calebevans/mulder-mcp:1.6.4@sha256:bbcc9a72703019e529aa0ce57be1e9579e7ce0112c745d2c88cca05dc9f521f7"
      ]
    }
  }
}
```

The image starts the MCP server over stdio without model credentials. `-i` keeps stdin open for the client. Omit `-t` so Docker leaves the protocol stream intact.

### 3. Scan your first case

With the sample capture mounted, call `scan_evidence` with these arguments.

```json
{"evidence_path": "/evidence", "case_id": "quickstart-demo"}
```

The scan opens `quickstart-demo`, identifies `smoke.pcap` as a network capture, and records its SHA-256 hash. Run a packet capture extractor to inspect the DNS query. After restarting with the same mounts, call `open_case` with the case ID. If `scan_evidence` returns `case_exists`, open the existing case or choose a new ID.

### Background extraction status

Servers on the same Linux host can observe a batch after opening its case. Share the writable case directory, including SQLite WAL and SHM files and the extraction lock files, across the servers or containers. Keep it on a local filesystem that supports POSIX advisory locks, and keep the case and its sidecars in place while a server uses them.

The submitting server executes the jobs. If it exits before committing completion, an observer reports the unfinished jobs as interrupted. Committed evidence stays in the case and interrupted jobs require an explicit new submission to run again. Each server tracks which summaries it has returned, so a newly connected server can retrieve committed results independently.

### Evidence access and native setup

Connect trusted clients. Tools run with the server user's permissions. They can read files, write case data and output files, and run forensic utilities. Clients connected to the same server process share an active case. The client controls what it sends to its model provider. Enrichment tools can send indicators to external services when called. [Client permissions](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#client-permissions)

For a native install with uv and Python 3.11+, use `uvx --from mulder-dfir==1.6.4 mulder serve` as the client command. If mulder is already installed, use `mulder serve`. Supply absolute evidence paths on the server host. Set `--db-dir` to choose the case directory. Some extractors require additional binaries or data files. To serve MCP from the full Docker image, add `mulder serve` after the image name. [Client configuration examples](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#using-mulder-as-an-mcp-server)

## Run an autonomous investigation

The full distribution includes an agent that catalogs evidence, extracts records, correlates events across systems, and tests alternative explanations before writing a report. It checks each phase before proceeding and requires findings to cite recorded tool calls. Outputs include Markdown and HTML reports, a searchable SQLite database, and a JSONL audit log. The CLI can export indicators of compromise and ATT&CK Navigator layers.

### Install on SIFT, Debian or Ubuntu

Configure a [model provider](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#common) and install `pipx` before running these commands.

```bash
sudo apt install git sleuthkit yara p7zip-full binutils
pipx install "mulder-dfir[forensics]"
mulder setup
mulder investigate /path/to/evidence my-case-id
```

For installation with uv, use `uv tool install "mulder-dfir[forensics]"`. The `forensics` extra installs Zircolite's Python dependencies. Run `mulder setup` as a regular user to download the rules, signatures, and utilities (about 2.2 GB). [Native installation guide](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#native-install)

### Run the full image with Docker

This example uses Anthropic. Export `ANTHROPIC_API_KEY` in your shell and replace `/absolute/evidence` with the host evidence directory. Use separate evidence and case directories as described in [step 1](https://github.com/calebevans/mulder#1-prepare-evidence-and-case-directories). The full image sets case directory ownership and permissions at startup.

```bash
mkdir -p "$HOME/mulder-cases"
docker run --rm -i \
  --mount "type=bind,source=/absolute/evidence,target=/evidence,readonly,bind-recursive=disabled" \
  --mount "type=bind,source=$HOME/mulder-cases,target=/home/mulder/.mulder/cases" \
  -e ANTHROPIC_API_KEY \
  ghcr.io/calebevans/mulder:1.6.4 mulder investigate /evidence my-case-id
```

The [container guide](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#running-a-container) covers Vertex AI, Bedrock, and disk operations that require FUSE.

## Investigation benchmarks

The v1.5.2 agent ran the [NIST CFReDS Data Leakage Case](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html) three times per model with the same evidence, prompts, and tools. Reports were scored against 20 items in the [NIST answer key](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf).

A **full match** states the exact fact in the key. **Detection** includes related evidence. A **false positive** is a claim the key contradicts. Scores are medians with ranges in parentheses. Runtime is the range across the three runs.

| Model | Full match | Detection | False positives | Runtime per run |
|-------|-----------:|----------:|----------------:|----------------:|
| Claude Opus 4.6 (Anthropic) | 45% (45–50) | 95% (90–95) | 10% (5–10) | 68–79 min |
| Kimi K3 (Bedrock, open weight) | 35% (35–50) | 90% (80–95) | 20% (20–25) | 52–70 min |
| GLM-5 (Bedrock, open weight) | 20% (20–25) | 75% (75–90) | 20% (10–25) | 60–63 min |

Claude Opus 4.6 used extended thinking. Kimi K3 and GLM-5 used native reasoning on Amazon Bedrock through LiteLLM. The table omits other models with low scores, incomplete catalogs, or unusable reports. Results apply to this dataset and configuration.

The [benchmark records](https://github.com/calebevans/mulder/blob/main/examples/README.md) include all nine runs shown above, with logs, reports, and scorecards, as well as earlier investigations. [Example HTML report](https://calebevans.github.io/mulder/examples/ndlc-v1.5.2/opus-4.6-run1/ndlc.report.html)

## Documentation

- [Usage guide](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md) covers installation, providers, case briefings, and CLI options.
- [Tool reference](https://github.com/calebevans/mulder/blob/main/docs/tool-manifest.md) lists MCP tools, inputs, and outputs.
- [Architecture and security model](https://github.com/calebevans/mulder/blob/main/docs/architecture.md) describes the investigation phases, checks, and trust boundaries.
- [Adding tools](https://github.com/calebevans/mulder/blob/main/docs/adding-tools.md) describes how to contribute a forensic tool.
- [Glossary](https://github.com/calebevans/mulder/blob/main/docs/glossary.md) defines forensic and project terminology.

Licensed under [Apache 2.0](https://github.com/calebevans/mulder/blob/main/LICENSE).
