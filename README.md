<p align="right">
  <a href="https://buymeacoffee.com/calebevans"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-black.png" alt="Buy Me a Coffee" height="36"></a>
</p>

<h1 align="center">mulder</h1>

<p align="center">
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers/io.github.calebevans%2Fmulder/versions/latest"><img src="https://img.shields.io/badge/MCP_Registry-listed-26695A" alt="Listed in the official MCP Registry"></a>
  <a href="https://pypi.org/project/mulder-dfir/"><img src="https://img.shields.io/pypi/v/mulder-dfir" alt="mulder-dfir on PyPI"></a>
  <a href="https://github.com/calebevans/mulder/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  🏆 <strong>1st Place</strong> · <a href="https://www.sans.org/press/announcements/sans-names-the-five-winners-of-find-evil-2026">SANS Institute Find Evil Hackathon 2026</a>
</p>

**mulder is a local Model Context Protocol (MCP) server for digital forensics and incident response.** Connect your MCP client to examine disk images, memory dumps, packet captures, and event logs. Each case keeps a searchable evidence database and an audit trail of the tools you ran.

- Follow a suspicious Windows logon into the execution artifacts from the same host.
- Find the DNS queries and connections a machine made around the time of an incident.
- Catalog a mixed evidence directory, then choose which files to extract.

## Use as an MCP server

You need an MCP client that can launch a local **stdio** server and a running Docker Engine that supports `bind-recursive=disabled`. The dedicated [mulder MCP image](https://github.com/calebevans/mulder/pkgs/container/mulder-mcp) is public. Release `1.6.4` supports Linux AMD64 and ARM64, with signed build provenance for the image index. The config below pins that release tag to the index digest in the [published MCP Registry manifest](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.calebevans%2Fmulder/versions/1.6.4).

### 1. Prepare evidence and case directories

Use two existing, absolute paths on the Docker daemon host. Keep them separate and non-overlapping, including through symlinks. Paths can contain spaces. Choose paths without commas or double quotes.

- **Evidence** mounts at `/evidence`. UID/GID `1000:1000` must be able to traverse the directory and read its files. The mount is read-only and excludes nested filesystems. Mount a nested filesystem directly or stage a copy of the files to examine them.
- **Cases** mounts at `/home/mulder/.mulder/cases` and persists across container restarts. UID/GID `1000:1000` needs write and traverse access, including access to existing case files and SQLite sidecars. On Linux with ordinary UID mapping, create a new dedicated directory with `sudo install -d -m 0700 -o 1000 -g 1000 /absolute/cases`.

For a reproducible first run, use the [guide's synthetic packet capture](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#open-your-first-case). It creates a `smoke.pcap` with one DNS query, plus separate evidence and cases directories. Apply the case directory permissions above as needed.

### 2. Connect your client

Replace both example host paths. For clients that use `mcpServers` JSON, add this entry. In a client with separate fields, use `docker` as the command and enter the arguments in order.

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

The image starts the stdio server by default. Keep `-i` so the client can send requests on stdin. A TTY would interfere with the protocol. The server starts without model-provider credentials.

### 3. Scan your first case

With the synthetic capture mounted, ask your client:

> Use mulder's `scan_evidence` tool with `evidence_path` set to `/evidence` and `case_id` set to `quickstart-demo`. Tell me what it found.

Expect `status: success`, `smoke.pcap` in the evidence tree, `total_items: 1` and `type_summary: {"network_capture": 1}`. The scan records the file's SHA-256 and creates and activates `quickstart-demo`. Extraction runs when you call an extraction tool. After reconnecting with the same mounts, use `open_case` with `case_id: quickstart-demo` to resume. If a repeat scan returns `case_exists`, open the existing case or choose a fresh ID.

### Evidence access and native setup

Connect trusted clients. Tools can read files accessible to the server process, write case data and tool outputs, and run configured forensic helpers. Clients sharing a server process also share its active case. Your client controls what it sends to its model provider, and configured enrichment tools can send indicator data to external services when called. [Client permissions](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#client-permissions)

For native stdio with uv and Python 3.11+, configure your client to run `uvx --from mulder-dfir==1.6.4 mulder serve`. For an existing install, use `mulder serve`. Pass absolute evidence paths on the server host and use `--db-dir` to choose where cases are saved. Individual extractors may need additional binaries or assets. The full container can also serve MCP with `mulder serve` after the image name. [Native and full-image client configurations](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#using-mulder-as-an-mcp-server)

## Run an autonomous investigation

The full distribution also includes an agent that takes an evidence directory through cataloging, extraction, cross-system analysis, alternative narrative and reporting. Quality gates check progress between phases, and findings must reference recorded tool calls. The agent tests alternative explanations before producing Markdown and HTML reports, a searchable SQLite case database and a JSONL audit log. You can export indicators of compromise and ATT&CK Navigator layers.

### Install on SIFT, Debian or Ubuntu

Configure a model provider for autonomous runs using the [provider guide](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#common).

```bash
sudo apt install git sleuthkit yara p7zip-full binutils
pipx install "mulder-dfir[forensics]"
mulder setup
mulder investigate /path/to/evidence my-case-id
```

Install `pipx` first, or use `uv tool install "mulder-dfir[forensics]"`. The `forensics` extra supplies Zircolite's Python dependencies. `mulder setup` downloads rule sets, signatures and helpers (~2.2 GB) as a regular user. See the [native install guide](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#native-install) for system dependencies and provider setup.

### Run the full image with Docker

With Docker running, export `ANTHROPIC_API_KEY` in your shell for this investigation. Replace `/absolute/evidence` with an existing host directory. Use a dedicated case directory that does not overlap the evidence directory. The mount template supports spaces in both paths. Use paths without commas or double quotes. The full image's entrypoint adjusts case directory ownership and permissions. Use Docker Engine with support for `bind-recursive=disabled`, which excludes nested evidence mounts.

```bash
mkdir -p "$HOME/mulder-cases"
docker run --rm -i \
  --mount "type=bind,source=/absolute/evidence,target=/evidence,readonly,bind-recursive=disabled" \
  --mount "type=bind,source=$HOME/mulder-cases,target=/home/mulder/.mulder/cases" \
  -e ANTHROPIC_API_KEY \
  ghcr.io/calebevans/mulder:1.6.4 mulder investigate /evidence my-case-id
```

See the [Usage Guide](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md#running-a-container) for Vertex AI, Bedrock, and disk operations that need FUSE.

## Investigation benchmarks

Reports from mulder’s v1.5.2 **autonomous agent** were scored against the independent [NIST CFReDS Data Leakage Case](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html) and its [published answer key](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf). The runs used the same evidence, prompts and tools. Across 20 ground-truth items, **full match** means the report stated the exact fact, **detection** includes related evidence, and **false positives** are claims the key contradicts.

| Model | Full match | Detection | False positives | Runtime per run |
|-------|-----------:|----------:|----------------:|----------------:|
| Claude Opus 4.6 (Anthropic) | 45% (45–50) | 95% (90–95) | 10% (5–10) | 68–79 min |
| Kimi K3 (Bedrock, open weight) | 35% (35–50) | 90% (80–95) | 20% (20–25) | 52–70 min |
| GLM-5 (Bedrock, open weight) | 20% (20–25) | 75% (75–90) | 20% (10–25) | 60–63 min |

Scores are medians with ranges across three runs per model. Claude Opus 4.6 used extended thinking. The two open-weight models used native reasoning on Amazon Bedrock through LiteLLM. Additional tested models were omitted from the table after low scores, incomplete catalogs or unusable reports. These measurements apply to this dataset, agent release and model setup. See the [benchmark records](https://github.com/calebevans/mulder/blob/main/examples/README.md) for all nine runs, logs, reports, scorecards and earlier investigations, or open an [example NIST case report](https://calebevans.github.io/mulder/examples/ndlc-v1.5.2/opus-4.6-run1/ndlc.report.html).

## Documentation

- [Usage guide](https://github.com/calebevans/mulder/blob/main/docs/usage-guide.md) for installation, providers, case briefings and CLI options.
- [Tool reference](https://github.com/calebevans/mulder/blob/main/docs/tool-manifest.md) for tool inputs and outputs.
- [Architecture and security model](https://github.com/calebevans/mulder/blob/main/docs/architecture.md) for the pipeline, quality gates and trust boundaries.
- [Contributing tools](https://github.com/calebevans/mulder/blob/main/docs/adding-tools.md) and [forensics glossary](https://github.com/calebevans/mulder/blob/main/docs/glossary.md).

Licensed under [Apache 2.0](https://github.com/calebevans/mulder/blob/main/LICENSE).
