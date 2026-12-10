"""Validate receipt collection with real serial and xdist pytest sessions."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUITE = """
import pytest

@pytest.mark.parametrize("value", [1, 2], ids=["sensitive-one", "sensitive-two"])
def test_parameters(value):
    assert value > 0

@pytest.mark.skip(reason="sensitive skip reason")
def test_skip():
    pass

@pytest.mark.xfail(reason="sensitive xfail reason", strict=True)
def test_xfail():
    assert False

def test_subtests(subtests):
    for value in (1, 1, 2):
        with subtests.test(msg="sensitive subtest", value=value):
            assert value > 0

def test_deselected():
    raise AssertionError("deselected case ran")
"""


def pytest_child(directory, selection, *args):
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
    }
    env.pop("PYTEST_ADDOPTS", None)
    env.pop("PYTEST_PLUGINS", None)
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "xdist.plugin",
            "-p",
            "tools.ready_pytest_receipt",
            selection,
            *args,
        ],
        cwd=directory,
        env=env,
        capture_output=True,
        text=True,
        timeout=35,
        check=False,
    )


def receipt(directory, name, *args):
    path = directory / (name + ".json")
    output = pytest_child(directory, *args, "--ready-receipt", path.name)
    assert path.is_file(), (output.stdout, output.stderr)
    raw = path.read_text(encoding="utf-8")
    assert "sensitive" not in raw and ".py::" not in raw
    return output, json.loads(raw)


def test_serial_and_xdist_produce_the_same_coverage_receipt(tmp_path):
    (tmp_path / "test_fixture.py").write_text(SUITE, encoding="utf-8")
    args = ("test_fixture.py", "--deselect=test_fixture.py::test_deselected")
    serial_output, serial = receipt(tmp_path, "serial", *args)
    parallel_output, parallel = receipt(tmp_path, "parallel", *args, "-n", "2")
    assert serial_output.returncode == parallel_output.returncode == 0, (
        parallel_output.stdout,
        parallel_output.stderr,
    )
    assert serial["status"] == parallel["status"] == "complete"
    assert (serial["workers"], parallel["workers"]) == (0, 2)
    for key in ("collection_sha256", "subtests_sha256", "testcase_sha256"):
        assert len(serial[key]) == 64 and serial[key] == parallel[key]
    assert parallel["selected"]["count"] == parallel["executed"]["count"] == 5
    assert parallel["deselected"]["count"] == 1
    assert parallel["testcase_outcomes"] == {"passed": 3, "skipped": 1, "xfail": 1}
    assert parallel["subtest_outcomes"] == {"passed": 3}


def test_failed_subtest_keeps_incomplete_evidence(tmp_path):
    (tmp_path / "test_fixture.py").write_text(
        "def test_case(subtests):\n"
        "    with subtests.test(msg='sensitive failure', value=2):\n"
        "        assert False\n",
        encoding="utf-8",
    )
    output, result = receipt(tmp_path, "failure", "test_fixture.py", "-n", "2")
    assert output.returncode == result["pytest_exit"] == 1
    assert result["status"] == "incomplete"
    assert "pytest_exit_nonzero" in result["reasons"]
    assert result["subtest_outcomes"] == {"failed": 1}


def test_collect_error_and_collect_only_have_incomplete_receipts(tmp_path):
    bad = tmp_path / "test_bad.py"
    bad.write_text("raise RuntimeError('sensitive collection error')\n", encoding="utf-8")
    output, result = receipt(tmp_path, "error", bad.name)
    assert output.returncode != 0 and result["pytest_exit"] == output.returncode
    assert result["status"] == "incomplete"
    assert result["collection_errors"] == 1
    assert "collection_error" in result["reasons"]

    valid = tmp_path / "test_ok.py"
    valid.write_text("def test_ok(): pass\n", encoding="utf-8")
    output, result = receipt(tmp_path, "collect-only", valid.name, "--collect-only")
    assert output.returncode == 0
    assert result["status"] == "incomplete"
    assert "selected_execution_mismatch" in result["reasons"]


def test_receipt_destination_is_opt_in_and_not_overwritten(tmp_path):
    (tmp_path / "test_fixture.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    output = pytest_child(tmp_path, "test_fixture.py")
    assert output.returncode == 0 and not list(tmp_path.glob("*.json"))

    path = tmp_path / "existing.json"
    path.write_text("existing", encoding="utf-8")
    output = pytest_child(tmp_path, "test_fixture.py", "--ready-receipt", path.name)
    assert output.returncode == 4
    assert path.read_text(encoding="utf-8") == "existing"
