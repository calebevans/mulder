#!/usr/bin/env python3
"""Exercise the built image without credentials or network access.

Run from the checkout (the normal entrypoint drops privileges):
    docker run --rm -i --pull=never --network none IMAGE python3 - \
        < scripts/container-smoke.py

Fixtures and tool outputs live in a temporary container directory. This checks
representative extraction paths, not forensic accuracy across every parser.
"""

import importlib
import importlib.util
import json
import os
import plistlib
import shlex
import shutil
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time
import zipfile
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path

NetFlowV5Record = tuple[str, int, str, int, int, int, int, int, float, float]


def run(*args: str | Path, cwd: Path | None = None, timeout: int = 180) -> str:
    print("RUN", shlex.join(str(arg) for arg in args), flush=True)
    result = subprocess.run(
        [str(arg) for arg in args], cwd=cwd, capture_output=True, text=True, timeout=timeout
    )
    if result.returncode:
        raise RuntimeError(f"exit {result.returncode}:\n{result.stdout}\n{result.stderr}")
    return result.stdout


def netflow_v5(flows: list[NetFlowV5Record]) -> bytes:
    """One NetFlow v5 export packet.

    Each flow is (src, sport, dst, dport, proto, flags, packets, bytes, first, last).
    """
    boot = min(f[8] for f in flows) - 100
    export = max(f[9] for f in flows) + 1
    header = struct.pack(
        "!HHIIIIBBH", 5, len(flows), int((export - boot) * 1000), int(export), 0, 0, 0, 0, 0
    )
    records = b"".join(
        struct.pack(
            "!4s4s4sHHIIIIHHBBBBHHBBH",
            socket.inet_aton(src),
            socket.inet_aton(dst),
            bytes(4),
            1,
            2,
            packets,
            octets,
            int((first - boot) * 1000),
            int((last - boot) * 1000),
            sport,
            dport,
            0,
            flags,
            proto,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        for src, sport, dst, dport, proto, flags, packets, octets, first, last in flows
    )
    return header + records


def netflow_smoke(work: Path) -> None:
    """Collect a synthetic NetFlow v5 export with the bundled nfcapd, then read it back
    through the NetFlow tools' own nfdump runner and parsers, so the csv layouts they
    expect are checked against the bundled nfdump rather than the unit tests' fake."""
    t0 = 1700000000.0
    flows = [
        ("192.0.2.10", 40000, "198.51.100.20", 443, 6, 0x1B, 10, 5000, t0, t0 + 5),
        ("192.0.2.10", 40001, "198.51.100.21", 53, 17, 0, 1, 80, t0 + 1, t0 + 1),
    ]
    collect = work / "nfcapd"
    collect.mkdir()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    collector = subprocess.Popen(
        ["nfcapd", "-w", collect, "-b", "127.0.0.1", "-p", str(port), "-I", "smoke"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        time.sleep(2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(netflow_v5(flows), ("127.0.0.1", port))
        time.sleep(2)
    finally:
        collector.terminate()  # nfcapd flushes and closes its file on SIGTERM
        output, _ = collector.communicate(timeout=30)
    assert collector.returncode == 0, output
    check_netflow_captures(collect, flows, output)
    print("PASS NetFlow collection and nfdump csv layouts", flush=True)


def check_netflow_captures(collect: Path, flows: list[NetFlowV5Record], output: str) -> None:
    from mulder.extractors.classifier import is_nfcapd
    from mulder.server.tools.netflow import core, tools

    def nfdump(read: list[str], mode: list[str], fmt: str | None, filter_expr: str | None) -> str:
        result = tools._run_nfdump(read, mode, fmt, filter_expr, 60)
        assert isinstance(result, tools.NfRun), result
        return result.stdout

    # A wall-clock rotation can leave empty files before or after the file
    # containing our single UDP datagram. Empty files have their own slot times.
    capture_stats = {}
    for capture in sorted(collect.glob("nfcapd.2*")):
        assert is_nfcapd(capture), f"classifier rejects {capture.name}"
        capture_stats[capture] = core.parse_dash_i(
            nfdump(["-I", "-r", str(capture)], [], None, None)
        )
    populated = [path for path, info in capture_stats.items() if info["Flows"] != 0]
    assert len(populated) == 1, (capture_stats, output)
    (capture,) = populated
    info = capture_stats[capture]
    assert info["Flows"] == len(flows) and info["First"] == int(min(f[8] for f in flows)), info

    read = ["-r", str(capture)]
    raw = core.parse_flow_csv(nfdump(read, ["-c", "10"], core.RAW_FMT, "any"))
    got = {(r.sa, r.sp, r.da, r.dp, r.proto, r.pkt, r.byt, r.first, r.last) for r in raw.rows}
    want = {(f[0], f[1], f[2], f[3], f[4], f[6], f[7], f[8], f[9]) for f in flows}
    assert raw.dropped == 0 and len(raw.rows) == len(flows) and got == want, (got, want)

    stats = core.parse_stat_csv(
        nfdump(read, ["-s", "srcip/flows", "-n", "5"], core.STAT_FMT, "any"), [True]
    )
    (row,) = stats.tables[0].rows
    assert (row.val, row.fl, row.byt) == ("192.0.2.10", 2, 5080), row

    seg_mode = ["-A", core.SEG_AGG_KEYS, "-s", "record/flows", "-n", "5"]
    segments = core.parse_flow_csv(nfdump(read, seg_mode, core.SEG_FMT, "any"))
    assert {(r.sa, r.da, r.fl) for r in segments.rows} == {("192.0.2.0", "198.51.100.0", 2)}

    empty = nfdump(read, ["-c", "10"], core.RAW_FMT, "src ip 203.0.113.99")
    assert core.parse_flow_csv(empty).saw_no_match, empty


def logtable_smoke(work: Path) -> None:
    """Load a few log rows and run every log table query on the image's own SQLite
    (3.37 on Ubuntu 22.04), so SQL that needs a newer SQLite fails the build and not an
    investigation."""
    from mulder import logtable
    from mulder.db import CaseDB

    rows: list[dict[str, object] | None] = [
        {"event_time": 1700000000, "actor": "a", "bytes": 5, "extra": {"region": "x"}},
        {"event_time": "2023-11-14T23:13:20+01:00", "actor": "b", "extra": {"region": "x"}},
        None,
    ]
    with CaseDB.create("logtable-smoke", str(work), work / "logtable-db") as db:
        source_id = db.register_source("smoke.log", str(work), "blake2b:smoke", "smoke", 3)
        loaded = logtable.ingest(db, "smoke.log", source_id, rows)
        assert loaded == {"rows": 2, "rows_no_time": 0, "rows_unparsed": 1}, loaded
        only_a = [{"field": "actor", "op": "prefix", "value": "A"}]
        top = logtable.top(db, "smoke.log", ["region", "actor"], filters=only_a)
        when = "2023-11-14T22:13:20Z"
        assert top["rows"] == [
            {
                "region": "x",
                "actor": "a",
                "count": 1,
                "first_seen": when,
                "last_seen": when,
                "bytes": 5,
            }
        ], top
        hist = logtable.histogram(db, "smoke.log", "hour", split_by="region")
        assert hist["rows"] == [
            {"bucket": "2023-11-14T22", "count": 2, "by": [{"value": "x", "count": 2}], "other": 0}
        ], hist
        page = logtable.rows(db, "smoke.log", newest_first=True, limit=1)
        assert page["rows_matched"] == 2 and page["truncated"], page
    print("PASS log table queries on SQLite", sqlite3.sqlite_version, flush=True)


def loose_logs_smoke(work: Path) -> None:
    """Run run_loose_logs on an access log with the image's own Zircolite, pySigma and
    SigmaHQ tree. Most generic web rules are keyword lists that the tool rewrites so
    Zircolite can convert them: a pySigma or Sigma update that breaks that fails here.
    Most exploit rules look for a path in cs-uri-query: one that has no query string
    must match as well."""
    from unittest.mock import MagicMock

    from mulder.audit import AuditLog
    from mulder.db import CaseDB
    from mulder.server import app
    from mulder.server.tools.looselogs import run_loose_logs

    logs = work / "weblogs"
    logs.mkdir()
    request = '203.0.113.9 - - [10/Oct/2023:13:55:36 +0000] "GET {} HTTP/1.1" 200 12 "-" "Mozilla"'
    uris = ("/", "/item.php?id=1%20UNION%20SELECT%201", "/cgi-bin/.%2e/%2e%2e/%2e%2e/bin/sh")
    (logs / "access.log").write_text("\n".join(request.format(uri) for uri in uris))
    db_dir = work / "looselogs-db"
    with CaseDB.create("looselogs-smoke", str(logs), db_dir) as db:
        app._cfg = app.ServerConfig(db_dir=db_dir)
        app._ctx = app.ServerContext(
            case_id="looselogs-smoke",
            db=db,
            correlator=MagicMock(),
            audit=AuditLog(db_dir / "looselogs-smoke.audit.jsonl"),
        )
        try:
            result = run_loose_logs.__wrapped__(str(logs))  # type: ignore[attr-defined]
        finally:
            app._ctx = app._cfg = None
    web = result["results"]["web"]
    assert web["sigma"].startswith("ok"), web
    assert web["rules_matched"].get("SQL Injection Strings In URI") == 1, web
    assert web["rules_matched"].get("CVE-2021-41773 Exploitation Attempt") == 1, web
    print("PASS SigmaHQ web server rules over an access log:", web["sigma"], flush=True)


def m365_smoke(work: Path) -> None:
    """Run mulder's Microsoft 365 rules through the bundled Zircolite and pySigma, one
    unified audit record per rule plus two that must not match. Zircolite drops a rule
    it cannot run without a word, which would read as a clean scan in an investigation."""
    from mulder import m365
    from mulder.server.tools import cloudlogs

    def record(operation: str, user: str = "alice@example.com", **parameters: str) -> m365.Record:
        found = m365.recognise(
            {
                "CreationTime": "2026-10-05T12:00:00",
                "Id": operation,
                "Operation": operation,
                "Workload": "Exchange",
                "UserId": user,
                "Parameters": [{"Name": n, "Value": v} for n, v in parameters.items()],
            }
        )
        assert found is not None, operation
        return found

    expected = {
        "Inbox Rule Created Or Changed": record("New-InboxRule", Name="x"),
        "Mailbox Forwarding Set": record(
            "Set-Mailbox", ForwardingSmtpAddress="smtp:x@example.org"
        ),
        "Mailbox Permission Granted": record("Add-MailboxPermission", AccessRights="FullAccess"),
        "Application Consent Granted": record("Consent to application."),
        "Credentials Added To An Application Or Service Principal": record(
            "Add service principal credentials."
        ),
        "Authentication Method Registered": record("User registered security info"),
        "Audit Logging Bypassed Or Disabled": record(
            "Set-MailboxAuditBypassAssociation", AuditBypassEnabled="True"
        ),
        "Transport Rule Created Or Changed": record(
            "New-TransportRule", BlindCopyTo="x@example.org"
        ),
    }
    system = "NT AUTHORITY\\SYSTEM (Microsoft.Exchange.ServiceHost)"
    quiet = [record("Add-MailboxPermission", user=system), record("Set-Mailbox", Identity="x")]
    status, parsed = cloudlogs._sigma_scan(
        "m365", [*expected.values(), *quiet], str(work), None, "low"
    )
    assert status == "ok" and parsed is not None, status
    matched = sorted(d["rule_title"] for d in parsed["detections"])
    assert matched == sorted(f"Microsoft 365 {title}" for title in expected), matched
    print("PASS Microsoft 365 Sigma rules through Zircolite", flush=True)


def signature_smoke(work: Path) -> None:
    marker = work / "marker.txt"
    marker.write_bytes(b"mulder_synthetic_signature")
    rule = work / "smoke.yara"
    rule.write_text('rule smoke { strings: $a = "mulder_synthetic_signature" condition: $a }')
    assert run("yara", rule, marker).split()[0] == "smoke"

    database = work / "smoke.ndb"
    database.write_text(f"MulderSmoke:0:*:{marker.read_bytes().hex()}\n")
    scan = subprocess.run(
        ["clamscan", "--database", database, marker], capture_output=True, text=True, timeout=60
    )
    assert scan.returncode == 1 and "MulderSmoke.UNOFFICIAL FOUND" in scan.stdout, scan
    print("PASS YARA and ClamAV synthetic detections", flush=True)


def plaso_smoke(work: Path) -> None:
    from mulder.server.tools.extract.plaso import _find_plaso_cmd

    log2timeline, psort = _find_plaso_cmd("log2timeline"), _find_plaso_cmd("psort")
    assert log2timeline and psort
    marker = work / "plaso-marker.txt"
    marker.write_text("synthetic timeline evidence")
    storage, events = work / "timeline.plaso", work / "events.jsonl"
    run(
        *log2timeline,
        "--storage_file",
        storage,
        "--parsers",
        "filestat",
        "--status_view",
        "none",
        "--single_process",
        "-u",
        marker,
    )
    run(*psort, "--status_view", "none", "-u", "-o", "json_line", "-w", events, storage)
    assert any(
        (event := json.loads(line)).get("data_type") == "fs:stat"
        and str(event.get("filename", "")).endswith("/plaso-marker.txt")
        for line in events.read_text().splitlines()
    )
    print("PASS Plaso filestat timeline and JSON query", flush=True)


def full_smoke() -> None:
    import mulder

    assert Path(mulder.__file__).is_relative_to("/app/src")
    assert run("mulder", "--version") == run("mulder-dfir", "--version")
    assert "investigate" in run("mulder", "investigate", "--help")
    workspace = Path("/mulder-investigation")
    assert workspace.stat().st_uid == os.getuid()
    assert (workspace / ".mcp.json").read_bytes() == Path("/app/.mcp.json").read_bytes()
    assert run("git", "-C", workspace, "ls-files").strip() == ".mcp.json"
    assert run("/opt/litellm/bin/python", "-c", "import sys; print(sys.prefix)").strip() == (
        "/opt/litellm"
    )
    proxy = importlib.import_module("mulder.orchestrator.proxy")
    with proxy.ProxyManager(models=["ollama/smoke"]):
        print("PASS LiteLLM proxy startup and health", flush=True)


def main() -> None:
    assert os.getuid() != 0, "Run through the image entrypoint as mulder"
    assert Path.home() == Path("/home/mulder"), "Unexpected HOME"
    from mulder.assets import install
    from mulder.assets.fetch import OfflineFetcher
    from mulder.assets.paths import asset_write_root, bin_dir

    options = install.SetupOptions(verify=True)
    plan = install.build_plan(options, asset_write_root(), bin_dir())
    assert plan.write_root == Path("/opt"), plan.write_root
    install.preflight(plan, options)
    report = install.provision(plan, options, fetch=OfflineFetcher())
    bad = [
        asset
        for asset in report.outcomes
        if asset.selected and asset.status not in ("up-to-date", "up-to-date (unmanaged)")
    ]
    assert not bad, bad
    shadowed = [asset for asset in report.outcomes if asset.shadowed_by]
    assert not shadowed, shadowed
    assert report.exit_code == 0, report.exit_code
    # Ransomware reference data, read through the code that uses it, and the
    # Hayabusa rules config its logon summary cannot read events without.
    from mulder.server.tools.composite import ransomware_family, remote_access

    catalog = remote_access._catalog()
    assert catalog is not None and "anydesk.exe" in catalog.exes, "LOLRMM catalog unreadable"
    assert "Apache License" in Path("/opt/lolrmm/LICENSE").read_text(), "LOLRMM licence missing"
    assert len(ransomware_family._corpus()) > 300, "ransom note corpus missing or empty"
    assert Path("/opt/hayabusa/rules/config/eventkey_alias.txt").is_file()

    for name in ("pyewf", "pysqlcipher3.dbapi2", "volatility3", "plaso", "mvt", "oletools"):
        importlib.import_module(name)
    from pysqlcipher3 import dbapi2

    with dbapi2.connect(":memory:") as connection:
        assert connection.execute("PRAGMA cipher_version").fetchone()[0]

    for name in ("aleapp", "ileapp", "zircolite", "signature-base", "didier-stevens"):
        root = Path("/opt") / name
        assert (root / ".git").is_dir(), f"Missing Git metadata: {root}"
        run("git", "-c", f"safe.directory={root}", "-C", root, "cat-file", "-e", "HEAD^{tree}")

    cache = Path.home() / ".cache/volatility3/symbols"
    with tempfile.TemporaryFile(dir=cache) as writable:
        writable.write(b"symbol cache is writable")
    for name in ("linux.zip", "windows.zip"):
        with zipfile.ZipFile(cache / name) as archive:
            entry = next(member for member in archive.infolist() if not member.is_dir())
            assert archive.read(entry), f"Empty symbol member: {name}/{entry.filename}"

    for command in (
        ("ewfinfo", "-V"),
        ("yara", "--version"),
        ("r2", "-v"),
        ("dotnet", "--list-runtimes"),
        ("zeek", "--version"),
        ("suricata", "-V"),
        ("chainsaw", "--version"),
        ("hayabusa", "help"),
        ("capa", "--version"),
        ("floss", "--version"),
        ("guestmount", "--version"),
        ("xmount", "--version"),
        ("ntfs-3g", "--version"),
        ("fuse2fs", "-V"),
        ("clamscan", "--version"),
        ("nfdump", "-V"),
        # By path: "evtx_dump" on PATH is python-evtx's script, another program.
        ("/opt/evtx-dump/evtx_dump", "--version"),
    ):
        run(*command)
    # The unprivileged mulder user can only mount NTFS through the source-built
    # external-FUSE ntfs-3g; the distro binary (integrated FUSE) refuses.
    ntfs_version = subprocess.run(["ntfs-3g", "--version"], capture_output=True, text=True).stderr
    assert "external FUSE" in ntfs_version, (
        f"ntfs-3g is not the external-FUSE build: {ntfs_version!r}"
    )
    # Exercise the shared .NET runtime and every installed forensic parser.
    for dll in (
        "AmcacheParser",
        "AppCompatCacheParser",
        "EvtxECmd",
        "JLECmd",
        "LECmd",
        "MFTECmd",
        "PECmd",
        "RBCmd",
        "RECmd",
        "SBECmd",
        "SrumECmd",
    ):
        path = next(Path("/opt/zimmermantools").rglob(f"{dll}.dll"))
        run("dotnet", path, "-h")

    with tempfile.TemporaryDirectory(prefix="mulder-smoke-") as directory:
        work = Path(directory)
        signature_smoke(work)
        plaso_smoke(work)
        # One Ethernet/IPv4/UDP DNS query. Offline decoders explicitly ignore
        # checksums so this tiny fixture needs no packet-generation dependency.
        dns = (
            struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\x05smoke\x07example\x00\x00\x01\x00\x01"
        )
        udp = struct.pack("!4H", 54321, 53, 8 + len(dns), 0) + dns
        ip = (
            struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                20 + len(udp),
                1,
                0,
                64,
                17,
                0,
                bytes((192, 0, 2, 1)),
                bytes((192, 0, 2, 53)),
            )
            + udp
        )
        packet = bytes.fromhex("00112233445566778899aabb0800") + ip
        pcap = work / "smoke.pcap"
        pcap.write_bytes(
            struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            + struct.pack("<IIII", 1700000000, 0, len(packet), len(packet))
            + packet
        )
        zeek = work / "zeek"
        zeek.mkdir()
        run("zeek", "-C", "-r", pcap, cwd=zeek)
        assert "smoke.example" in (zeek / "dns.log").read_text()

        suricata = work / "suricata"
        suricata.mkdir()
        rules = work / "smoke.rules"
        rules.write_text(
            'alert udp any any -> any 53 (msg:"mulder smoke DNS"; sid:1000001; rev:1;)\n'
        )
        config = work / "suricata.yaml"
        if not os.access("/etc/suricata/suricata.yaml", os.R_OK):
            print(
                "NOTE packaged Suricata config missing or unreadable; using synthetic config",
                flush=True,
            )
        config.write_text(
            "%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n"
            "      filetype: regular\n      filename: eve.json\n      types:\n        - alert\n"
        )
        if os.access("/etc/suricata/rules", os.R_OK | os.X_OK):
            assert any(Path("/etc/suricata/rules").glob("*.rules")), "ET rules missing"
        else:
            print(
                "NOTE packaged Suricata rules unreadable; verify their inventory as root",
                flush=True,
            )
        run(
            "suricata",
            "--runmode",
            "single",
            "-k",
            "none",
            "-r",
            pcap,
            "-c",
            config,
            "-S",
            rules,
            "-l",
            suricata,
        )
        events = [json.loads(line) for line in (suricata / "eve.json").read_text().splitlines()]
        assert any(event.get("alert", {}).get("signature_id") == 1000001 for event in events)

        netflow_smoke(work)
        logtable_smoke(work)
        loose_logs_smoke(work)
        m365_smoke(work)

        evidence = work / "email.raw"
        original = (b"Contact smoke@example.org for the smoke test.\n" * 100).ljust(8192, b"\0")
        evidence.write_bytes(original)
        run("ewfacquire", "-u", "-q", "-t", work / "evidence", evidence)
        pyewf = importlib.import_module("pyewf")
        handle = pyewf.handle()
        try:
            handle.open(pyewf.glob(str(work / "evidence.E01")))
            assert handle.read_buffer(len(original)) == original, "E01 roundtrip differs"
        finally:
            handle.close()
        print("PASS E01 acquisition and pyewf byte-for-byte readback", flush=True)
        bulk = work / "bulk"
        run("bulk_extractor", "-E", "email", "-j", "1", "-o", bulk, evidence)
        assert "smoke@example.org" in (bulk / "email.txt").read_text()

        for name in ("aleapp", "ileapp"):
            source = work / f"{name}-input"
            output = work / f"{name}-output"
            output.mkdir()
            if name == "aleapp":
                fixture = source / "data/misc/adb/adb_keys"
                fixture.parent.mkdir(parents=True)
                fixture.write_text("AAAA smoke@mulder-smoke-host\n")
                expected = "mulder-smoke-host"
            else:
                fixture = source / "Library/Preferences/com.apple.wifi-private-mac-networks.plist"
                fixture.parent.mkdir(parents=True)
                fixture.write_bytes(
                    plistlib.dumps(
                        {
                            "List of scanned networks with private mac": [
                                {"SSID_STR": "mulder-smoke-wifi", "BSSID": "00:11:22:33:44:55"}
                            ]
                        }
                    )
                )
                expected = "mulder-smoke-wifi"
            run(
                "python3",
                f"/opt/{name}/{name}.py",
                "-t",
                "fs",
                "-i",
                source,
                "-o",
                output,
                cwd=work,
                timeout=300,
            )
            assert any(expected in path.read_text() for path in output.rglob("*.tsv")), name
            assert list(output.rglob("tabler-icons.css")), f"{name} report assets missing"
            print(f"PASS {name} synthetic artifact and HTML assets", flush=True)
    try:
        distribution("mulder-dfir")
    except PackageNotFoundError:
        assert os.getuid() == os.getgid() == 1000
        assert Path.cwd() == Path.home()
        for module in ("claude_agent_sdk", "litellm", "mulder.orchestrator", "mulder.cli"):
            assert importlib.util.find_spec(module) is None, module
        for executable in ("claude", "litellm", "entrypoint.sh"):
            assert shutil.which(executable) is None, executable
        for excluded_path in ("/app", "/opt/litellm", "/mulder-investigation"):
            assert not Path(excluded_path).exists(), excluded_path
    else:
        full_smoke()
    print("PASS container smoke checks", flush=True)


if __name__ == "__main__":
    main()
