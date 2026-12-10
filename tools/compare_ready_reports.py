"""Check frozen Ready A/B inputs and retained reports without running CI.

Usage: python tools/compare_ready_reports.py PLAN.json RUNS.json REPORT_ROOT
Run in the Git repository holding the frozen commits. Reports live at
REPORT_ROOT/<sample>/ready-pytest-<python>-<phase>/pytest-<phase>.xml.
The plan identifies common_commit, A/B endpoints (commit and tree), and the
exact patch (paths and sha256). Runs are keyed by A1, B1, B2, A2. Each run
records id, checkout, tree, conclusion and jobs. Each job records conclusion,
runner_seconds, environment and steps. Optional collection and subtest
digests record externally captured coverage for the matching pytest phase.
"""

import argparse
import hashlib
import json
import math
import re
import subprocess
from collections import Counter
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

PYTHONS = ("3.10", "3.11")
PHASES = ("parallel", "serial")
SAMPLES = ("A1", "B1", "B2", "A2")
JOB_STEPS = {
    **{f"full-check-{v}": (*PHASES, "ruff", "architecture", "phibench") for v in PYTHONS},
    **{f"installed-package-{v}": ("build", "wheel-smoke") for v in PYTHONS},
    "dashboard-browser": ("browser",),
    "host-compatibility-windows": ("host-tests", "wheel-smoke"),
    "host-compatibility-macos": ("host-tests", "wheel-smoke"),
}
MAX_REPORT_BYTES = 32 * 1024 * 1024
CONFIG_SUFFIXES = {".cfg", ".ini", ".json", ".lock", ".toml", ".yaml", ".yml"}


def object_or_empty(value):
    return value if isinstance(value, dict) else {}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hex_digest(value, size):
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{size}}}", value) is not None


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.PIPE, timeout=15)


def source_path(path):
    if not isinstance(path, str) or "\\" in path:
        return False
    parts = PurePosixPath(path).parts
    return (
        path.startswith("src/")
        and len(parts) > 1
        and not set(parts[1:]) & {"..", ".github", "test", "tests", "fixtures", "config", "configs"}
        and PurePosixPath(path).suffix.lower() not in CONFIG_SUFFIXES
        and not parts[-1].startswith("test_")
    )


def source_evidence(plan, issues):
    """Compare pinned trees using a binary, rename-disabled endpoint diff."""
    endpoints = object_or_empty(plan.get("endpoints"))
    base = plan.get("common_commit")
    commits = [object_or_empty(endpoints.get(arm)).get("commit") for arm in ("A", "B")]
    if plan.get("schema_version") != 1 or not all(hex_digest(sha, 40) for sha in [base, *commits]):
        issues.append("plan: schema_version=1 and full commit SHAs required")
        return {}
    try:
        if git("cat-file", "-t", base).strip() != b"commit":
            issues.append("plan: common_commit does not identify a commit")
        for arm, commit in zip(("A", "B"), commits):
            if git("cat-file", "-t", commit).strip() != b"commit":
                issues.append(f"plan: {arm} does not identify a commit")
            tree = git("rev-parse", f"{commit}^{{tree}}").decode().strip()
            if tree != endpoints[arm].get("tree"):
                issues.append(f"plan: {arm} tree mismatch")
            git("merge-base", "--is-ancestor", base, commit)
        flags = ("--no-ext-diff", "--no-textconv", "--no-renames")
        paths = git("diff", *flags, "--name-only", "-z", *commits, "--")
        changed = sorted(path for path in paths.decode().split("\0") if path)
        delta = git(
            "diff",
            *flags,
            "--binary",
            "--full-index",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            *commits,
            "--",
        )
    except (OSError, UnicodeError, subprocess.SubprocessError):
        issues.append("plan: Git could not validate the commits, trees and common ancestor")
        return {}
    sha256 = digest(delta)
    patch = object_or_empty(plan.get("patch"))
    if not changed or not all(source_path(path) for path in changed):
        issues.append("plan: nonempty src-only optimization diff required (no tests or config)")
    if changed != patch.get("paths") or sha256 != patch.get("sha256"):
        issues.append("plan: actual endpoint diff does not match the frozen optimization")
    return {"paths": changed, "sha256": sha256}


def read_report(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES or b"<!DOCTYPE" in raw.upper() or b"\0" in raw:
        raise ValueError("unsupported XML encoding, DTD or size")
    root = ElementTree.fromstring(raw)
    if root.tag != "testsuite" and root.tag != "testsuites":
        raise ValueError("expected JUnit testsuite or testsuites")
    suite_counts = Counter()
    cases = Counter()
    for suite in root.iter("testsuite"):
        for key in ("tests", "failures", "errors", "skipped"):
            count = int(suite.attrib[key])
            if count < 0:
                raise ValueError("negative suite count")
            suite_counts[key] += count
        for node in suite.findall("testcase"):
            label = (node.attrib["classname"], node.attrib["name"])
            outcome, reason = "passed", ""
            for child in node:
                if child.tag in {"failure", "error", "skipped"}:
                    if outcome != "passed":
                        raise ValueError("multiple testcase outcomes")
                    outcome = "xfail" if child.get("type") == "pytest.xfail" else child.tag
                    if child.tag == "skipped":
                        reason = child.get("message", "")
            cases[(*label, outcome, reason)] += 1
    if not cases or suite_counts["tests"] < sum(cases.values()):
        raise ValueError("empty or inconsistent testcase inventory")
    outcomes = Counter()
    for row, count in cases.items():
        outcomes[row[2]] += count
    if (
        suite_counts["failures"] < outcomes["failure"]
        or suite_counts["errors"] < outcomes["error"]
        or suite_counts["skipped"] < outcomes["skipped"] + outcomes["xfail"]
    ):
        raise ValueError("suite outcome counts understate testcase outcomes")
    return {
        "xml_sha256": digest(raw),
        "case_multiset_sha256": digest(json.dumps(sorted(cases.items())).encode()),
        "testcase_elements": sum(cases.values()),
        "outcomes": dict(outcomes),
        "suite": dict(suite_counts),
    }


def check_job(where, name, job, reference_jobs, issues):
    if name not in JOB_STEPS:
        issues.append(f"{where}: unexpected job")
        return
    if job.get("conclusion") != "success":
        issues.append(f"{where}: job missing or unsuccessful ({job.get('conclusion')})")
    env = object_or_empty(job.get("environment"))
    if not (
        isinstance(env.get("python"), str)
        and env["python"]
        and isinstance(env.get("runner_image"), str)
        and env["runner_image"]
        and hex_digest(env.get("dependency_manifest_sha256"), 64)
    ):
        issues.append(f"{where}: Python, image or dependency evidence missing")
    if reference_jobs.setdefault(name, env) != env:
        issues.append(f"{where}: environment mismatch")
    steps = object_or_empty(job.get("steps"))
    for step in JOB_STEPS[name]:
        if steps.get(step) != "success":
            issues.append(f"{where}: {step} missing or unsuccessful ({steps.get(step)})")


def check_reports(sample, run, jobs, report_root, reference_reports, issues):
    reports = {}
    for version in PYTHONS:
        job = object_or_empty(jobs.get(f"full-check-{version}"))
        for phase in PHASES:
            key = f"{version}/{phase}"
            where = f"{sample}/{key}"
            path = report_root / sample / f"ready-pytest-{version}-{phase}"
            try:
                report = read_report(path / f"pytest-{phase}.xml")
            except FileNotFoundError:
                if run:
                    issues.append(f"{where}: report missing")
                continue
            except (OSError, ValueError, KeyError, ElementTree.ParseError) as exc:
                issues.append(f"{where}: invalid report ({type(exc).__name__})")
                continue
            reports[key] = report
            suite = report["suite"]
            if suite["failures"] or suite["errors"]:
                issues.append(f"{where}: test failures or errors")
            coverage = {}
            for field in ("collection_sha256", "subtests_sha256"):
                value = object_or_empty(job.get(field)).get(phase)
                if hex_digest(value, 64):
                    coverage[field] = value
                else:
                    issues.append(f"{where}: {field} missing from retained evidence")
            report["coverage"] = coverage
            signature = (report["case_multiset_sha256"], suite, coverage)
            if reference_reports.setdefault(key, signature) != signature:
                issues.append(f"{where}: test inventory or outcome mismatch")
    return reports


def audit(plan, runs, report_root):
    issues = []
    result = {"source": source_evidence(plan, issues), "samples": {}, "issues": issues}
    reference_jobs = {}
    reference_reports = {}
    run_ids = set()
    total_seconds = 0
    endpoints = object_or_empty(plan.get("endpoints"))
    for sample in SAMPLES:
        arm = sample[0]
        run = object_or_empty(runs.get(sample))
        endpoint = object_or_empty(endpoints.get(arm))
        if not run:
            issues.append(f"{sample}: run metadata missing")
        run_id = run.get("id")
        unique_run = type(run_id) is int and run_id > 0 and run_id not in run_ids
        if run:
            if not unique_run:
                issues.append(f"{sample}: run id missing or reused")
            else:
                run_ids.add(run_id)
            if run.get("checkout") != endpoint.get("commit") or run.get("tree") != endpoint.get(
                "tree",
            ):
                issues.append(f"{sample}: actual checkout differs from the frozen endpoint")
            if run.get("conclusion") != "success":
                issues.append(f"{sample}: run did not succeed ({run.get('conclusion')})")
        jobs = object_or_empty(run.get("jobs"))
        sample_cost = 0
        job_summaries = {}
        unknown_cost = []
        for name in sorted(jobs.keys() | JOB_STEPS.keys()):
            job = object_or_empty(jobs.get(name))
            seconds = job.get("runner_seconds")
            if type(seconds) in {int, float} and 0 <= seconds < 1e9 and math.isfinite(seconds):
                sample_cost += seconds
            else:
                unknown_cost.append(name)
            if job:
                job_summaries[name] = {
                    "runner_seconds": None if name in unknown_cost else seconds,
                    "conclusion": job.get("conclusion"),
                    "steps": object_or_empty(job.get("steps")),
                    "environment": object_or_empty(job.get("environment")),
                }
            if run:
                check_job(f"{sample}/{name}", name, job, reference_jobs, issues)
        if run and unknown_cost:
            issues.append(f"{sample}: actual runner cost is incomplete")
        reports = check_reports(sample, run, jobs, report_root, reference_reports, issues)
        result["samples"][sample] = {
            "id": run_id,
            "conclusion": run.get("conclusion"),
            "checkout": run.get("checkout"),
            "tree": run.get("tree"),
            "observed_runner_seconds": sample_cost,
            "unknown_cost_jobs": unknown_cost,
            "jobs": job_summaries,
            "reports": reports,
        }
        if unique_run:
            total_seconds += sample_cost
    result["observed_runner_seconds"] = total_seconds
    result["status"] = "INCONCLUSIVE" if issues else "COMPARABLE"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("runs", type=Path)
    parser.add_argument("report_root", type=Path)
    args = parser.parse_args()
    try:
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        runs = json.loads(args.runs.read_text(encoding="utf-8"))
        result = audit(object_or_empty(plan), object_or_empty(runs), args.report_root)
    except (OSError, ValueError) as exc:
        result = {"status": "INCONCLUSIVE", "issues": [f"invalid inputs ({type(exc).__name__})"]}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "COMPARABLE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
