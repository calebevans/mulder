# Container releases

The `Release` workflow builds AMD64 on `ubuntu-24.04` and ARM64 on
`ubuntu-24.04-arm`. Each platform builds natively. CI builds and smoke-tests
both architectures, and the required `Container build` check passes only
when both succeed.

Stable releases build the full `ghcr.io/calebevans/mulder` image and the lean
stdio `ghcr.io/calebevans/mulder-mcp` image. Platform images are pushed by
digest. Once both builds for an image succeed, the workflow
combines them into one image index and publishes the version, minor, major,
and `latest` tags. Platform caches have separate scopes so an AMD64 build
does not replace ARM64's cache.

## Publish a new release

1. Merge the version-preparation PR and wait for CI to pass.
2. Create and push the matching tag, such as `v1.6.10`. This starts the separate
   PyPI workflow, including its configured environment approval.
3. Publish the GitHub release for that tag. This starts the workflow for both
   containers.

The container workflow checks that the tag identifies a published stable
release, matches the package version, and is the latest release before updating
the shared image tags. It checks that the workflow run's tag ref and SHA match
the checked-out release and builds both platforms from that commit.

## Recover a failed container release

For a transient package-mirror or network failure, rerun the failed container
workflow. Keep package checksum verification enabled.

To rebuild an image independently, dispatch from the published release tag.
Use the same tag in both arguments so the provenance identifies that release.
The default dispatch rebuilds the full image.

```bash
gh workflow run release.yml --repo calebevans/mulder --ref v1.6.10 -f tag=v1.6.10
gh workflow run release.yml --repo calebevans/mulder --ref v1.6.10 -f tag=v1.6.10 -f publish_mcp=true
```

The second command rebuilds the lean image. Both commands use the workflow
and source from the verified tag. PyPI publishing runs separately from image
recovery.

If full-image recovery needs a workflow fix, merge the fix into `main` and
dispatch the full rebuild with `--ref main -f tag=v1.6.10`. It uses the workflow
from `main` and the source from the release tag. The lean image requires a
tag-scoped run to preserve the provenance used by the Registry verifier.
Application or Dockerfile fixes require a new release.

Release notes remain on the GitHub release.

## Official MCP Registry

The listing is `io.github.calebevans/mulder`. It contains one Docker stdio
package for the lean `ghcr.io/calebevans/mulder-mcp` image. The root
`server.json` is the authoring template. Its `0.0.0` version and all-zero
digest are placeholders. The publication workflow uses the rendered artifact.

### Validate a release

1. Confirm control of the `calebevans` Registry namespace and link the public
   GHCR package to `calebevans/mulder`. Enable GitHub immutable releases
   before publishing the stable release. Its tag must point to a commit on
   protected `main`, and its version must match `src/mulder/__init__.py`.
   [GitHub immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)
2. Obtain the lean **index** digest from the completed Release run. Confirm the
   exact version tag resolves to it with
   `docker buildx imagetools inspect ghcr.io/calebevans/mulder-mcp:X.Y.Z`.
3. Run **Publish to MCP Registry** on protected `main` with the release tag
   and index digest. Leave `manifest_sha256` empty for validation only.

The workflow checks the immutable release attestation and proves the tagged
commit belongs to protected `main` before checking image provenance. It reads the
version tag and digest anonymously from GHCR, and checks both Linux image
configs for the Registry ownership label and matching OCI source, version,
and revision labels. It verifies the signed index subject against the
`Release` workflow and the release tag and commit.

Download the `mcp-registry-review-1` artifact from the first attempt. It contains `server.json`,
`server.sha256`, `release.json` with the tag, commit and platform digests,
`provenance.json`, `docker-argv.json` with a launch example, and the
publisher validation log. The workflow uses a checksum-pinned copy of the
[official Registry schema](https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json)
and a Sigstore-verified publisher. The Registry validation endpoint checks
the payload without creating a listing.

To exercise rendering locally after downloading the schema to `/tmp/mcp-schema.json`,
you can use a placeholder release version and a nonzero fixture digest:

```bash
uv run --no-project --with jsonschema==4.26.0 python scripts/render-mcp-registry.py \
  render 1.7.0 "sha256:$(printf 'a1%.0s' {1..32})" /tmp/mcp-schema.json /tmp/mulder-server.json
```

### Approve submission

Create the `mcp-registry-publish` GitHub environment with at least one named
maintainer account as a required reviewer. Limit deployment to protected
`main` and disable administrator bypass in the environment settings. GitHub's
review history API exposes approval records by run ID and omits the run attempt
and the environment's bypass setting. The publish job checks for an explicit
approval by a configured reviewer of the same environment ID. [GitHub review history API](https://docs.github.com/en/rest/actions/workflow-runs#get-the-review-history-for-a-workflow-run)

Confirm the immutable release tag and review the manifest checksum,
namespace, release commit/version, index and both child digests, provenance,
and launch arguments. Dispatch the same workflow with the same tag and index
digest and set `manifest_sha256` to the reviewed checksum. In **Review
deployments**, select the production environment and approve with the exact
comment printed in the run summary, `Approve MCP Registry RUN_ID sha256:MANIFEST_SHA256`.
The publish job verifies that approval and the downloaded manifest checksum
before GitHub OIDC login. Start a fresh dispatch for each submission attempt.

The publication job checks for the exact version before and after submission.
A matching active record is success. Different content, deletion, or
deprecation requires maintainer intervention. After an ambiguous result,
check the exact version and retry only if it remains absent, using the same
tag, index and manifest checksum in a fresh approved run. Keep the review
artifact with release records for retries after Actions artifact expiration.
Correct published content with a higher approved Registry version. Verify the
latest record and Gallery ingestion separately before announcing discovery.

### Review the Docker launch

The lean image defaults to stdio. Review the Docker argv with `-i` and
`--rm`, two `--mount` values before the image, and no TTY or trailing
package arguments. Use separate, non-overlapping absolute paths on the Docker
daemon host. Prepare a writable case directory for UID/GID `1000:1000` and
a readable evidence directory, which can be empty. Use a Docker Engine that
supports `bind-recursive=disabled`. The evidence mount is read-only and its
nested mounts are excluded.

```bash
docker run -i --rm \
  --mount "type=bind,source=/srv/mulder cases,target=/home/mulder/.mulder/cases" \
  --mount "type=bind,source=/srv/forensic evidence,target=/evidence,readonly,bind-recursive=disabled" \
  "ghcr.io/calebevans/mulder-mcp@sha256:<approved-index-digest>"
```

Replace the digest placeholder before running this command. In client JSON,
use `"command": "docker"` and put each argument in its own array element,
including each entire mount specification as a single element. Spaces in
paths are supported. Commas and double quotes are unsupported by the mount
template. Docker Desktop paths must be shared with the Docker VM, and remote
daemons require paths on the remote host.
