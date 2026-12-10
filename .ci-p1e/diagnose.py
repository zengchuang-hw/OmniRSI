"""Single-use fork diagnostic; publish only sanitized structured summaries."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import platform
import pstats
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(os.environ["RUNNER_TEMP"]) / "p1e"
RAW = OUT / "private"
PUBLIC = OUT / "summaries"
NODES = [
    "tests/apps/test_project_service_reuse.py::"
    "test_independent_profile_deadline_still_runs_bounded_stop",
    "tests/apps/test_project_service_reuse.py::"
    "test_stagnation_is_advisory_and_recover_does_not_retrigger",
    "tests/apps/test_project_service_reuse.py::"
    "test_continue_after_failed_final_retains_each_final[INCONCLUSIVE]",
    "tests/benchmark/test_benchmark_compare.py::"
    "test_required_card_delivery_controls_pair_eligibility[alias-exact-fit]",
    "tests/benchmark/test_benchmark_compare.py::"
    "test_bad_native_receipt_keeps_verified_arm_in_report[last_observation-sha256]",
    "tests/benchmark/test_benchmark_compare.py::"
    "test_unverifiable_archived_runtime_is_that_attempts_gap[missing-missing]",
]
ALLOWED = [".ci-p1e/diagnose.py", ".github/workflows/ci-nightly.yml"]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True, timeout=15).strip()


def save(name, value):
    (PUBLIC / f"{name}.json").write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def clean():
    return not git("status", "--porcelain", "--untracked-files=no")


def safe_file(filename):
    if filename.startswith("<") or filename == "~":
        return "<builtin>"
    path = Path(filename).resolve()
    for parent, prefix in [(ROOT, "repo"), (Path(sys.base_prefix), "python")]:
        try:
            return prefix + "/" + path.relative_to(parent).as_posix()
        except ValueError:
            pass
    return "<external>/" + path.name


def profile_summary(path):
    stats = pstats.Stats(str(path))
    rows = []
    for (filename, line, function), (primitive, calls, own, cumulative, _) in stats.stats.items():
        rows.append(
            {
                "file": safe_file(filename),
                "line": line,
                "function": function,
                "primitive_calls": primitive,
                "calls": calls,
                "self_seconds": round(own, 6),
                "cumulative_seconds": round(cumulative, 6),
            }
        )
    focus = [
        r
        for r in rows
        if (
            r["file"].endswith(("/subprocess.py", "/shutil.py", "/argparse.py"))
            or "repo/src/inferrsi/apps/cli/" in r["file"]
            or r["file"].endswith("/tests/fixtures/service_reuse.py")
            or any(
                s in r["function"].lower()
                for s in ("waitpid", "sleep", "poll", "copyfile", "openssl_sha")
            )
        )
    ]
    save(
        "profile",
        {
            "scope": "pytest parent process only; no child CPU profiling",
            "warning": (
                "cumulative values overlap and must not be summed; "
                "profiler timings are not normal timings"
            ),
            "total_self_seconds": stats.total_tt,
            "total_calls": stats.total_calls,
            "top_cumulative": sorted(rows, key=lambda r: -r["cumulative_seconds"])[:60],
            "top_self": sorted(rows, key=lambda r: -r["self_seconds"])[:40],
            "focus": sorted(focus, key=lambda r: -r["cumulative_seconds"]),
        },
    )


def run(mode):
    report = RAW / f"{mode}.xml"
    profile = RAW / "profile.pstats"
    command = [sys.executable, "-m"]
    if mode == "profile":
        command += ["cProfile", "-o", str(profile), "-m"]
    command += [
        "pytest",
        "-o",
        "addopts=",
        "-q",
        "-ra",
        "--durations=10",
        "--junitxml=" + str(report),
        "--basetemp=" + str(RAW / (mode + "-tmp")),
        *NODES,
    ]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + str(ROOT)
    started = time.monotonic()
    timed_out = False
    with (RAW / f"{mode}.log").open("w", encoding="utf-8") as log:
        proc = subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            code = proc.wait(timeout=280)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                code = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                code = proc.wait(timeout=5)
        finally:
            # Clean up only this invocation's process group, including leftover children.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    elapsed = time.monotonic() - started
    cases = []
    if report.exists():
        for case in ET.parse(report).getroot().iter("testcase"):
            status = next(
                (s for s in ("failure", "error", "skipped") if case.find(s) is not None), "passed"
            )
            cases.append(
                {
                    "node": case.get("classname", "").replace(".", "/")
                    + ".py::"
                    + case.get("name", ""),
                    "seconds": float(case.get("time", "0")),
                    "status": status,
                }
            )
    complete = (
        code == 0
        and not timed_out
        and elapsed < 300
        and len(cases) == len(NODES)
        and sorted(c["node"] for c in cases) == sorted(NODES)
        and all(c["status"] == "passed" for c in cases)
        and clean()
    )
    save(
        mode,
        {
            "mode": mode,
            "exit_code": code,
            "timed_out": timed_out,
            "process_wall_seconds": round(elapsed, 6),
            "cases": cases,
            "six_nodes_complete": complete,
            "tracked_tree_clean": clean(),
            "junit_sha256": hashlib.sha256(report.read_bytes()).hexdigest()
            if report.exists()
            else None,
        },
    )
    if mode == "profile" and profile.exists():
        profile_summary(profile)
    return complete


def main():
    OUT.mkdir(exist_ok=False)
    RAW.mkdir()
    PUBLIC.mkdir()
    state = {"normal_started": False, "profile_started": False, "diagnostic_complete": False}
    try:
        changes = git("diff", "--name-only", "HEAD^", "HEAD").splitlines()
        versions = {
            p: importlib.metadata.version(p) for p in ("pytest", "pytest-xdist", "PyYAML", "ruff")
        }
        metadata = {
            "head": git("rev-parse", "HEAD"),
            "parent": git("rev-parse", "HEAD^"),
            "tree": git("rev-parse", "HEAD^{tree}"),
            "changed_paths": changes,
            "python": platform.python_version(),
            "system": platform.system(),
            "machine": platform.machine(),
            "packages": versions,
            "image_os": os.environ.get("ImageOS"),
            "image_version": os.environ.get("ImageVersion"),
            "nodes": NODES,
            "tracked_tree_clean": clean(),
        }
        save("metadata", metadata)
        if not (
            sys.platform == "linux"
            and platform.python_version() == "3.11.18"
            and changes == ALLOWED
            and clean()
        ):
            state["stop_reason"] = "source_or_environment_precondition"
            return 1
        state["normal_started"] = True
        if not run("normal"):
            state["stop_reason"] = "normal_incomplete"
            return 1
        state["profile_started"] = True
        if not run("profile"):
            state["stop_reason"] = "profile_incomplete"
            return 1
        state["diagnostic_complete"] = True
        return 0
    except Exception as exc:
        state["stop_reason"] = "diagnostic_exception"
        state["exception_type"] = type(exc).__name__
        return 1
    finally:
        save("state", state)
        print(json.dumps(state, sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
