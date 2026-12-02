# Install Mulder in Cline

Use the dedicated Mulder MCP image for release 1.6.4. Mulder runs locally over
standard input and output. It requires Docker with support for
`bind-recursive=disabled` and uses no Mulder API key. The first pull may take
several minutes.

```sh
docker pull ghcr.io/calebevans/mulder-mcp:1.6.4@sha256:0c65a3e92eb8ece00144cc6824484e4c610518273f2c55d893f2e418b320e4f0
```

1. Ask which evidence directory to use. For a smoke test, use a new directory
   containing only a synthetic text file, such as `sample.log` with the line
   `2026-01-01T00:00:00Z synthetic smoke test`. Resolve the directory to an
   absolute path on the Docker host. The directory must exist and container
   UID/GID 1000 must be able to traverse it and read its files. Use a path
   without commas or double quotes. Keep each mount specification in one
   argument so paths with spaces work.
2. In the Cline editor extension, open **MCP Servers → Configure MCP Servers**
   and add the `mulder` entry under `mcpServers` in
   `cline_mcp_settings.json`. Preserve other entries. Replace
   `/absolute/path/to/evidence` in the example with the absolute path.

```json
{
  "mcpServers": {
    "mulder": {
      "type": "stdio",
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "--network", "none",
        "--mount", "type=bind,source=/absolute/path/to/evidence,target=/evidence,readonly,bind-recursive=disabled",
        "--mount", "type=volume,source=mulder-cline-cases,target=/home/mulder/.mulder/cases",
        "ghcr.io/calebevans/mulder-mcp:1.6.4@sha256:0c65a3e92eb8ece00144cc6824484e4c610518273f2c55d893f2e418b320e4f0",
        "serve"
      ],
      "autoApprove": []
    }
  }
}
```

For the Cline CLI, open the add-server wizard with the equivalent command. Use
the same evidence path and review the proposed settings before saving.
For a noninteractive smoke test, add `--yes` after `install` and before
`mulder`.

```sh
cline mcp install mulder -- docker run --rm -i --network none \
  --mount 'type=bind,source=/absolute/path/to/evidence,target=/evidence,readonly,bind-recursive=disabled' \
  --mount 'type=volume,source=mulder-cline-cases,target=/home/mulder/.mulder/cases' \
  ghcr.io/calebevans/mulder-mcp:1.6.4@sha256:0c65a3e92eb8ece00144cc6824484e4c610518273f2c55d893f2e418b320e4f0 serve
```

Docker mounts the evidence read-only and excludes nested mounts. The named
volume persists case databases, audit logs and report output across container
restarts. Use a different volume name to isolate unrelated investigations.
The default setup keeps the server offline. Your configured Cline model
provider can receive tool results, so choose a provider appropriate for the
evidence.

In Cline, verify that Mulder connects and call `list_cases`. For a smoke test
with synthetic files, call `scan_evidence` with
`{"evidence_path":"/evidence","case_id":"cline-smoke"}`. Verify that the
manifest shows the sample file. Reconnect the server and call `list_cases`
again to verify that the case persisted. Mulder tool calls use container paths
such as `/evidence`.

If Cline cannot connect, check that Docker is running, Cline can find the
`docker` executable, and the evidence path exists on the Docker host. Use
`-i` to keep the MCP connection open and leave TTY allocation disabled.
