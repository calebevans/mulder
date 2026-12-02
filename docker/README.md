# Container build inputs

The default `runtime` target installs the public package in editable mode at
`/app` and starts `mulder investigate`. The `mcp-runtime` target installs a
wheel staged by `packaging/mcp-image/stage.py` and starts `mulder serve` as
UID/GID 1000. Both come from the same native forensic runtime.

Use uv 0.12.7 to regenerate the hash-pinned production requirements after
editing `pyproject.toml` or `uv.lock`.

```sh
python3 scripts/container-requirements.py
```

MVT pins several packages that Mulder also uses. Both images use the tested
certifi, click, cryptography, packaging, pydantic and pydantic-core versions
from `mvt-compatible-requirements.txt`. This supplies the packaging version
used by the build backend, too. The Sigma packages retain the v1.6.2 versions,
which support MVT's packaging pin. When updating these versions in the
Dockerfile, recheck the shared resolver, package inventory and extractor tests
on both architectures. The public package and development environment use
their own project lock.

The LiteLLM venv uses the same native Python ABI and installs separately from
forensic packages and Mulder. Its direct pins came from the isolated venv in
the v1.6.2 release image. The system Python remains shared by Mulder and the
forensic tools.

Use the native CI matrix to compare the OCI layer inventories and run both
variants. A full rebuild keeps the existing per-architecture `container-*`
cache scopes, and the MCP build writes `container-mcp-*`. Both can restore the
other variant's shared layers. Source-only edits leave tool provisioning,
dependency installation and the proxy cached. Apt repositories and asset feeds
can change without changing a Dockerfile input, so refresh those layers
deliberately with a scoped `docker buildx build --no-cache-filter <stage>` on a
native builder.


On a FUSE-capable native runner, verify raw ext4, EWF and NTFS mounts with
the synthetic fixture. Only this probe passes the device and capability.

```sh
docker run --rm -i --network none --cap-add SYS_ADMIN --device /dev/fuse \
  --entrypoint python3 IMAGE - < scripts/container-fuse-smoke.py
```

The full image takes `IMAGE python3 -` in place of
`--entrypoint python3 IMAGE -`.

## Dispatching an approved MCP image release

After the release workflow changes are in an approved stable release tag,
dispatch the MCP image build from that same tag. For example, replace
`vX.Y.Z` with the published version in both arguments.

```sh
gh workflow run release.yml --repo calebevans/mulder \
  --ref vX.Y.Z -f tag=vX.Y.Z -f publish_mcp=true
```

The tag and commit must match the workflow run's source so the signed OCI
provenance satisfies the MCP Registry listing workflow. Publication takes a
lock per image and rechecks the latest release and tag commit before promoting
aliases.
