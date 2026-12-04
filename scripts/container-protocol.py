"""Compare Docker MCP transports and reopen a synthetic case across image variants."""

import argparse
import contextlib
import json
import os
import secrets
import select
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any, cast
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

CASE_DIR = "/home/mulder/.mulder/cases"
CASE_ID = "image-smoke"
PROTOCOL_VERSION = "2025-06-18"
Message = dict[str, Any]
NO_THROTTLE = ["--mem-limit", "0", "--cpu-limit", "0"]


def docker(*args: str, env: dict[str, str] | None = None) -> str:
    return subprocess.check_output(["docker", *args], text=True, timeout=180, env=env).strip()


class Client:
    def __init__(self, exchange: Callable[[Message], Message | None]) -> None:
        self.exchange = exchange
        self.next_id = 0

    def request(self, method: str, params: Message | None = None) -> Message:
        self.next_id += 1
        request: Message = {"jsonrpc": "2.0", "method": method, "id": self.next_id}
        if params is not None:
            request["params"] = params
        response = self.exchange(request)
        assert response is not None, request
        assert response.get("id") == request["id"] and "result" in response, response
        return cast(Message, response["result"])

    def catalog(self) -> tuple[Message, dict[str, Message]]:
        identity = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "container-smoke", "version": "1"},
            },
        )
        self.exchange({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = {}
        cursor = None
        while True:
            page = self.request("tools/list", {"cursor": cursor} if cursor else {})
            for tool in page["tools"]:
                assert tool["name"] not in tools, tool["name"]
                tools[tool["name"]] = tool
            cursor = page.get("nextCursor")
            if not cursor:
                break
        assert {"scan_evidence", "open_case", "search", "finalize_report"} <= tools.keys()
        return identity["serverInfo"], tools

    def call(self, name: str, **args: Any) -> Message:
        result = self.request("tools/call", {"name": name, "arguments": args})
        assert not result.get("isError"), result
        if "structuredContent" in result:
            return cast(Message, result["structuredContent"])
        return cast(Message, json.loads(result["content"][0]["text"]))


@contextlib.contextmanager
def stdio(
    command: Sequence[str],
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> Iterator[Client]:
    with subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        cwd=cwd,
        env=env,
    ) as process:
        stdin, stdout = process.stdin, process.stdout
        assert stdin is not None and stdout is not None

        def exchange(message: Message) -> Message | None:
            stdin.write(json.dumps(message) + "\n")
            stdin.flush()
            if "id" not in message:
                return None
            if not select.select([stdout], [], [], 90)[0]:
                raise TimeoutError(f"Timed out waiting for {message['method']}")
            return cast(Message, json.loads(stdout.readline()))

        try:
            yield Client(exchange)
            stdin.close()
            assert process.wait(timeout=45) == 0
            assert stdout.read() == "", "Unexpected trailing stdout"
        finally:
            if process.poll() is None:
                process.kill()


@contextlib.contextmanager
def http(image: str, command: Sequence[str]) -> Iterator[Client]:
    token = secrets.token_urlsafe(32)
    container = docker(
        "run",
        "--pull=never",
        "-d",
        "-p",
        "127.0.0.1::8000",
        "-e",
        "MULDER_HTTP_TOKEN",
        image,
        *command,
        "--transport",
        "streamable-http",
        "--host",
        "0.0.0.0",
        env={**os.environ, "MULDER_HTTP_TOKEN": token},
    )
    try:
        address = docker("port", container, "8000/tcp")
        assert address.startswith("127.0.0.1:"), address
        endpoint = f"http://{address}/mcp"
        deadline = time.monotonic() + 90
        while True:
            try:
                urlopen(Request(endpoint, method="GET"), timeout=2).close()
            except HTTPError as error:
                assert error.code == 401, error.code
                break
            except (URLError, TimeoutError, ConnectionError):
                if time.monotonic() >= deadline:
                    raise TimeoutError(docker("logs", container)) from None
                time.sleep(0.25)
            else:
                raise AssertionError("Unauthenticated request accepted")
        try:
            urlopen(Request(endpoint, headers={"Authorization": "Bearer wrong"}), timeout=5)
        except HTTPError as error:
            assert error.code == 401, error.code
        else:
            raise AssertionError("Invalid token accepted")

        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }

        def exchange(message: Message) -> Message | None:
            request = Request(endpoint, headers=headers, data=json.dumps(message).encode())
            with urlopen(request, timeout=90) as response:
                session = response.headers.get("Mcp-Session-Id")
                if session:
                    headers["Mcp-Session-Id"] = session
                if "id" not in message:
                    assert response.status == 202
                    return None
                if response.headers.get_content_type() == "application/json":
                    return cast(Message, json.load(response))
                for line in response:
                    if line.startswith(b"data:"):
                        event = json.loads(line[5:])
                        if event.get("id") == message["id"]:
                            return cast(Message, event)
            raise AssertionError(f"No MCP response for {message['method']}")

        yield Client(exchange)
        docker("stop", "-t", "10", container)
        assert docker("inspect", "-f", "{{.State.ExitCode}}", container) == "0"
    finally:
        docker("rm", "-f", container)


def permissions(path: Path) -> tuple[int, int, int]:
    info = path.stat()
    return info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)


def inspect_case(cases: Path, evidence: Path, lean: str, mounts: Sequence[str]) -> None:
    database = cases / f"{CASE_ID}.db"
    fixture_python(
        lean,
        mounts,
        f"""
import sqlite3

with sqlite3.connect('file:{CASE_DIR}/{database.name}?mode=ro', uri=True) as db:
    assert db.execute('PRAGMA integrity_check').fetchone() == ('ok',)
""",
        lean=True,
    )
    audit = cases / f"{CASE_ID}.audit.jsonl"
    # A rootless daemon maps the container UID/GID through its user namespace.
    # Check numeric ownership where the server sees it, and compare a separate
    # host snapshot around the MCP calls to catch ownership or mode changes.
    owners = docker(
        "run",
        "--rm",
        "--network",
        "none",
        *mounts,
        "--entrypoint",
        "stat",
        lean,
        "-c",
        "%u:%g",
        f"{CASE_DIR}/{database.name}",
        f"{CASE_DIR}/{audit.name}",
    )
    assert owners.splitlines() == ["1000:1000", "1000:1000"], owners
    lines = [json.loads(line) for line in audit.read_text().splitlines()]
    assert {"scan_evidence", "open_case", "search"} <= {
        event.get("tool_name") for event in lines
    }, lines
    assert "fixturelogin" in evidence.read_text()


def fixture_python(image: str, mounts: Sequence[str], script: str, *, lean: bool) -> str:
    entry = ["--entrypoint", "python3", image] if lean else [image, "python3"]
    return docker("run", "--rm", "--network", "none", *mounts, *entry, "-c", script)


def render_and_decrypt(full: str, lean: str, mounts: Sequence[str]) -> None:
    common = f"from pathlib import Path\ncases = Path({CASE_DIR!r})\n"
    fixture_python(
        full,
        mounts,
        common
        + """
from pysqlcipher3 import dbapi2

db = dbapi2.connect(str(cases / 'encrypted.sqlite'))
db.execute("PRAGMA key = 'container-test'")
db.execute("CREATE TABLE fixture (note TEXT)")
db.execute("INSERT INTO fixture VALUES ('synthetic ciphertext')")
db.commit()
db.close()
""",
        lean=False,
    )
    for image, is_lean in ((full, False), (lean, True)):
        fixture_python(
            image,
            mounts,
            common
            + f"""
from mulder.report.case_report import write_case_report
from mulder.server.tools.phone import _try_sqlcipher

lines, error = _try_sqlcipher(cases / 'encrypted.sqlite', ['container-test'])
assert not error and 'synthetic ciphertext' in lines, (lines, error)
report = write_case_report({CASE_ID!r}, cases)
assert report.sources == 1, report
assert "offline rendering, without finalization" in report.markdown.read_text()
assert 'logs.syslog' in report.markdown.read_text()
assert report.html is not None and 'fixturelogin' in report.html.read_text()
""",
            lean=is_lean,
        )


def check_batch_role(
    run: Sequence[str],
    mounts: Sequence[str],
    image: str,
    command: Sequence[str],
) -> None:
    tools = "mcp__mulder__start_extraction_batch,mcp__mulder__list_sources"
    env = ["-e", f"MULDER_ALLOWED_TOOLS={tools}"]
    args = [*run, *mounts, *env, image, *command, "--case-id", CASE_ID, *NO_THROTTLE]
    with stdio(args) as client:
        client.catalog()
        batch = client.call(
            "start_extraction_batch",
            tasks=[{"tool": "list_sources"}, {"tool": "get_bookmarks"}],
        )
        assert batch["status"] == "submitted", batch
        assert batch["tasks_not_available"][0]["tool"] == "get_bookmarks", batch
        client.call("wait_all", batch_ids=[batch["batch_id"]])
        result = client.call("get_completed_results", batch_id=batch["batch_id"])
        assert result["results_returned"] == 1, result
        assert result["results"][0]["tool"] == "list_sources", result


def check_images(full: str, lean: str, package_cli: str | None = None) -> None:
    assert "investigate" in docker(
        "run", "--rm", "--network", "none", full, "mulder", "investigate", "--help"
    )
    default_full = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", full],
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert default_full.returncode == 2 and "EVIDENCE_PATH" in default_full.stderr
    version = docker("run", "--rm", "--network", "none", lean, "--version")
    assert version == docker("run", "--rm", "--network", "none", full, "mulder", "--version")
    assert "serve" in docker("run", "--rm", "--network", "none", lean, "--help")

    with tempfile.TemporaryDirectory(prefix="mulder-container-") as temp:
        root = Path(temp)
        evidence = root / "evidence"
        evidence.mkdir()
        fixture = evidence / "auth.log"
        fixture.write_text(
            "Mar  4 12:38:02 web01 sshd[1234]: Accepted password for fixturelogin "
            "from 203.0.113.9 port 5\n"
        )
        original = fixture.read_bytes(), permissions(fixture), permissions(evidence)
        cases = root / "cases"
        # Prepare a disposable bind mount for the documented host UID/GID.
        docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "0:0",
            "--entrypoint",
            "install",
            "-v",
            f"{root}:/check",
            lean,
            "-d",
            "-o",
            "1000",
            "-g",
            "1000",
            "/check/cases",
        )
        mounts = ["-v", f"{evidence}:/evidence:ro", "-v", f"{cases}:{CASE_DIR}"]
        run = ["docker", "run", "--rm", "-i", "--pull=never", "--network", "none"]
        try:
            with stdio(
                [*run, *mounts, full, "mulder", "serve", "--transport", "stdio", *NO_THROTTLE]
            ) as client:
                expected = client.catalog()
                created = client.call("scan_evidence", evidence_path="/evidence", case_id=CASE_ID)
                assert created.get("case_id") == CASE_ID, created
                indexed = client.call("run_loose_logs", evidence_path="/evidence/auth.log")
                assert indexed.get("status") in {"ok", "success"}, indexed
                found = client.call("search", query="fixturelogin")
                assert found.get("result_count", 0) > 0, found
                rejected = client.call(
                    "start_extraction_batch",
                    tasks=[
                        {"tool": "nonexistent_tool", "args": {}},
                    ],
                )
                assert rejected.get("status") == "error", rejected

            before = {path.name: permissions(path) for path in cases.iterdir()}
            with stdio([*run, *mounts, lean]) as client:
                assert client.catalog() == expected
            with stdio([*run, *mounts, lean, "serve", *NO_THROTTLE]) as client:
                client.catalog()
                reopened = client.call("open_case", case_id=CASE_ID)
                assert reopened.get("status") == "success", reopened
                repeated = client.call("search", query="fixturelogin")
                assert repeated["results"] == found["results"], repeated
            assert before == {path.name: permissions(path) for path in cases.iterdir()}
            inspect_case(cases, fixture, lean, mounts)
            render_and_decrypt(full, lean, mounts)
            check_batch_role(run, mounts, full, ["mulder", "serve"])
            check_batch_role(run, mounts, lean, ["serve"])

            readonly = subprocess.run(
                [*run, "-v", f"{cases}:{CASE_DIR}:ro", lean],
                input="",
                capture_output=True,
                text=True,
                timeout=90,
            )
            assert readonly.returncode != 0 and not readonly.stdout
            assert "Read-only file system" in readonly.stderr, readonly.stderr

            wrong_owner = root / "unwritable"
            blocked_mode = 0o500 if os.getuid() == 1000 else 0o700
            wrong_owner.mkdir(mode=blocked_mode)
            bad_owner = subprocess.run(
                [*run, "-v", f"{wrong_owner}:{CASE_DIR}", lean],
                input="",
                capture_output=True,
                text=True,
                timeout=90,
            )
            assert bad_owner.returncode != 0 and not bad_owner.stdout
            assert "Permission denied" in bad_owner.stderr, bad_owner.stderr
            assert not list(wrong_owner.iterdir())
            assert permissions(wrong_owner) == (os.getuid(), os.getgid(), blocked_mode)

            with http(full, ["mulder", "serve"]) as client:
                assert client.catalog() == expected
            with http(lean, ["serve"]) as client:
                assert client.catalog() == expected

            if package_cli:
                env = {
                    "PATH": os.environ["PATH"],
                    "HOME": temp,
                    "MULDER_DB_DIR": str(root / "pkg"),
                }
                with stdio([package_cli, "serve"], cwd=temp, env=env) as client:
                    assert client.catalog() == expected
            assert original == (fixture.read_bytes(), permissions(fixture), permissions(evidence))
        finally:
            # Only the disposable fixture is owned by the container UID/GID.
            docker(
                "run",
                "--rm",
                "--network",
                "none",
                "--user",
                "0:0",
                "--entrypoint",
                "rm",
                "-v",
                f"{root}:/check",
                lean,
                "-r",
                "/check/cases",
            )

    print(
        f"PASS {len(expected[1])} tools, stdio/HTTP catalogue, cross-image case reopen and mounts"
    )


def check_lean(lean: str) -> None:
    with stdio(
        ["docker", "run", "--rm", "-i", "--pull=never", "--network", "none", lean]
    ) as client:
        expected = client.catalog()
    with http(lean, ["serve"]) as client:
        assert client.catalog() == expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", nargs="+")
    parser.add_argument("--lean-only", action="store_true")
    parser.add_argument("--package-cli", type=str)
    args = parser.parse_args()
    if args.lean_only and len(args.images) == 1:
        check_lean(args.images[0])
    elif not args.lean_only and len(args.images) == 2:
        check_images(args.images[0], args.images[1], args.package_cli)
    else:
        parser.error("Specify FULL LEAN images, or --lean-only LEAN")
