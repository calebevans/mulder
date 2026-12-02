import runpy
from pathlib import Path

import pytest

from mulder.server.tools.netflow import core, tools

SMOKE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/container-smoke.py"))
FLOWS = [
    ("192.0.2.10", 40000, "198.51.100.20", 443, 6, 0x1B, 10, 5000, 1700000000.0, 1700000005.0),
    ("192.0.2.10", 40001, "198.51.100.21", 53, 17, 0, 1, 80, 1700000001.0, 1700000001.0),
]
RAW_HEADER = "firstSeen,lastSeen,proto,srcAddr,srcPort,dstAddr,dstPort,flags,packets,bytes\n"
TCP = "1700000000.000,1700000005.000,6,192.0.2.10,40000,198.51.100.20,443,...AP.SF,10,5000\n"
UDP = "1700000001.000,1700000001.000,17,192.0.2.10,40001,198.51.100.21,53,........,1,80\n"


@pytest.mark.parametrize("empty_first", [True, False])
@pytest.mark.parametrize("scenario", ["valid", "missing", "wrong_bytes", "all_empty"])
def test_netflow_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, empty_first: bool, scenario: str
) -> None:
    older = tmp_path / "nfcapd.202612020535"
    newer = tmp_path / "nfcapd.202612020540"
    # A layout-2 header meets the real classifier's magic check. Stub only the
    # nfdump process; production parsers still parse the recorded output layouts.
    for path in (older, newer):
        path.write_bytes(b"\x0c\xa5\x02\x00")
    empty, populated = (older, newer) if empty_first else (newer, older)
    inspected = []

    def nfdump(
        read: list[str], mode: list[str], fmt: str | None, filter_expr: str | None, timeout: int
    ) -> tools.NfRun:
        path = Path(read[-1])
        if read[0] == "-I":
            inspected.append(path)
            count = 0 if path == empty or scenario == "all_empty" else 2
            first = 1796190000 if count == 0 else 1700000000
            stdout = f"Ident: smoke\nFlows: {count}\nFirst: {first}\n"
        else:
            assert path == populated
            if filter_expr != "any":
                assert filter_expr == "src ip 203.0.113.99"
                stdout = "No matching flows\n"
            elif fmt == core.RAW_FMT:
                udp = UDP.replace(",80\n", ",81\n") if scenario == "wrong_bytes" else UDP
                stdout = RAW_HEADER + TCP + ("" if scenario == "missing" else udp)
            elif fmt == core.STAT_FMT:
                stdout = (
                    "ts,te,td,pr,val,fl,flP,ipkt,ipktP,ibyt,ibytP,ipps,ibps,ibpp\n"
                    "2023-11-14 22:13:20,2023-11-14 22:13:25,5.000,any,192.0.2.10,"
                    "2,100.0,11,100.0,5080,100.0,2,8128,461\n"
                )
            else:
                assert fmt == core.SEG_FMT
                stdout = (
                    "firstSeen,lastSeen,srcAddr,dstAddr,packets,bytes,flows\n"
                    "1700000000.000,1700000005.000,192.0.2.0,198.51.100.0,11,5080,2\n"
                )
        return tools.NfRun(stdout, "", 0, read + mode, 0.0, 0.0, [])

    monkeypatch.setattr(tools, "_run_nfdump", nfdump)
    if scenario == "valid":
        SMOKE["check_netflow_captures"](tmp_path, FLOWS, "collector output")
    else:
        with pytest.raises(AssertionError):
            SMOKE["check_netflow_captures"](tmp_path, FLOWS, "collector output")
    assert inspected == [older, newer]
