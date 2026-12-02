import os
import subprocess
from pathlib import Path

import pytest

UPDATE = Path(__file__).resolve().parents[1] / "docker/apt-update.sh"


@pytest.mark.parametrize(
    ("recover_on", "expected_status", "expected_calls"),
    [
        (1, 0, ["update --error-on=any"]),
        (
            3,
            0,
            ["update --error-on=any", "5", "update --error-on=any", "15", "update --error-on=any"],
        ),
        (
            0,
            100,
            [
                "update --error-on=any",
                "5",
                "update --error-on=any",
                "15",
                "update --error-on=any",
                "30",
                "update --error-on=any",
            ],
        ),
    ],
)
def test_strict_update_retry(
    tmp_path: Path, recover_on: int, expected_status: int, expected_calls: list[str]
) -> None:
    apt = tmp_path / "apt-get"
    apt.write_text(
        "#!/bin/sh\n"
        '[ "$#" -eq 2 ] && [ "$1" = update ] && [ "$2" = --error-on=any ] || exit 42\n'
        'printf "%s\\n" "$*" >> "$CALLS"\n'
        'n=$(grep -c "^update " "$CALLS")\n'
        '[ "$n" -eq "$RECOVER_ON" ] && exit 0\n'
        'printf "%s\\n" "E: File has unexpected size" >&2\n'
        "exit 100\n"
    )
    sleep = tmp_path / "sleep"
    sleep.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n')
    apt.chmod(0o755)
    sleep.chmod(0o755)
    calls = tmp_path / "calls"
    result = subprocess.run(
        ["sh", str(UPDATE)],
        env={
            **os.environ,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "CALLS": str(calls),
            "RECOVER_ON": str(recover_on),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == expected_status, result.stderr
    assert calls.read_text().splitlines() == expected_calls
