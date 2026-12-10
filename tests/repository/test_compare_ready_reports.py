"""Check that the Ready auditor preserves coverage and failed-run costs."""

import copy
import subprocess

import pytest

from tools import compare_ready_reports as audit


def commit(repo, files):
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ],
        cwd=repo,
        check=True,
    )
    return audit.git("rev-parse", "HEAD").decode().strip()


def endpoint(sha):
    return {"commit": sha, "tree": audit.git("rev-parse", f"{sha}^{{tree}}").decode().strip()}


def report_path(root, sample, version="3.10", phase="parallel"):
    return root / sample / f"ready-pytest-{version}-{phase}" / f"pytest-{phase}.xml"


def report_xml(*, case="one", result=""):
    skipped = int("skipped" in result)
    failed = int("failure" in result)
    return (
        f'<testsuites><testsuite tests="2" failures="{failed}" errors="0" skipped="{skipped}">'
        f'<testcase classname="test_sample" name="{case}" time="1">{result}</testcase>'
        '<testcase classname="test_sample" name="duplicate" time="1"/>'
        "</testsuite></testsuites>"
    )


@pytest.fixture
def comparison(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.chdir(repo)
    audit.git("init", "-q")
    sha_a = commit(repo, {"src/value.py": "VALUE = 1\n", "tests/test_value.py": "# same\n"})
    sha_b = commit(repo, {"src/value.py": "VALUE = 2\n"})
    plan = {
        "schema_version": 1,
        "common_commit": sha_a,
        "endpoints": {"A": endpoint(sha_a), "B": endpoint(sha_b)},
    }
    # This is a frozen input artifact, using the documented Git diff flags.
    patch = audit.git(
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--binary",
        "--full-index",
        "--no-color",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        sha_a,
        sha_b,
        "--",
    )
    plan["patch"] = {"paths": ["src/value.py"], "sha256": audit.digest(patch)}
    runs = {}
    reports = tmp_path / "reports"
    for ident, sample in enumerate(audit.SAMPLES, 1):
        frozen = plan["endpoints"][sample[0]]
        jobs = {}
        for name, steps in audit.JOB_STEPS.items():
            job = {
                "conclusion": "success",
                "runner_seconds": 20,
                "environment": {
                    "python": "3.10.22" if name.endswith("3.10") else "3.11.18",
                    "runner_image": "fixture-image",
                    "dependency_manifest_sha256": "1" * 64,
                },
                "steps": dict.fromkeys(steps, "success"),
            }
            if name.startswith("full-check-"):
                job["collection_sha256"] = dict.fromkeys(audit.PHASES, "2" * 64)
                job["subtests_sha256"] = dict.fromkeys(audit.PHASES, "3" * 64)
            jobs[name] = job
        runs[sample] = {
            "id": ident,
            "checkout": frozen["commit"],
            "tree": frozen["tree"],
            "conclusion": "success",
            "jobs": jobs,
        }
        for version in audit.PYTHONS:
            for phase in audit.PHASES:
                path = report_path(reports, sample, version, phase)
                path.parent.mkdir(parents=True)
                path.write_text(report_xml(), encoding="utf-8")
    return plan, runs, reports


def test_matching_reports_can_be_compared_without_a_performance_verdict(comparison):
    result = audit.audit(*comparison)
    assert result["status"] == "COMPARABLE"
    assert result["issues"] == []
    assert result["observed_runner_seconds"] == 4 * 7 * 20
    assert result["samples"]["B2"]["reports"]["3.11/serial"]["outcomes"] == {"passed": 2}


@pytest.mark.parametrize(
    ("field", "reason"),
    [
        ("commit", "full commit SHAs"),
        ("tree", "A tree mismatch"),
        ("ancestor", "could not validate"),
        ("patch", "does not match the frozen optimization"),
        ("tests", "nonempty src-only optimization diff"),
        ("configuration", "nonempty src-only optimization diff"),
        ("workflow", "nonempty src-only optimization diff"),
        ("checkout", "actual checkout differs"),
    ],
)
def test_unfrozen_source_is_rejected(comparison, field, reason):
    plan, runs, reports = comparison
    if field == "commit":
        plan["endpoints"]["A"]["commit"] = "HEAD"
    elif field == "tree":
        plan["endpoints"]["A"]["tree"] = "a" * 40
    elif field == "ancestor":
        plan["common_commit"] = plan["endpoints"]["B"]["commit"]
    elif field == "patch":
        plan["patch"]["sha256"] = "a" * 64
    elif field == "checkout":
        runs["A1"]["checkout"] = plan["endpoints"]["B"]["commit"]
    else:
        path = {
            "tests": "tests/test_value.py",
            "configuration": "src/settings.yml",
            "workflow": ".github/workflows/ci-ready.yml",
        }[field]
        sha = commit(reports.parent / "repo", {path: "# changed\n"})
        plan["endpoints"]["B"] = endpoint(sha)
    result = audit.audit(*comparison)
    assert result["status"] == "INCONCLUSIVE"
    assert any(reason in issue for issue in result["issues"])
    assert result["observed_runner_seconds"] == 560


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("node", "inventory or outcome mismatch"),
        ("skip", "inventory or outcome mismatch"),
        ("collection", "inventory or outcome mismatch"),
        ("xfail", "inventory or outcome mismatch"),
        ("failure", "test failures or errors"),
        ("missing", "report missing"),
        ("malformed", "invalid report"),
        ("empty", "invalid report"),
        ("environment", "environment mismatch"),
        ("missing_environment", "dependency evidence missing"),
        ("missing_collection", "collection_sha256 missing"),
        ("cancelled", "job missing or unsuccessful (cancelled)"),
        ("specialized", "phibench missing or unsuccessful"),
    ],
)
def test_partial_or_changed_evidence_preserves_cost(comparison, change, reason):
    plan, runs, reports = comparison
    path = report_path(reports, "B1")
    job = runs["B1"]["jobs"]["full-check-3.10"]
    if change == "node":
        path.write_text(report_xml(case="other"), encoding="utf-8")
    elif change in {"skip", "xfail", "failure"}:
        states = {
            "skip": '<skipped message="reason"/>',
            "xfail": '<skipped type="pytest.xfail"/>',
            "failure": "<failure/>",
        }
        path.write_text(report_xml(result=states[change]), encoding="utf-8")
    elif change == "missing":
        path.unlink()
    elif change == "malformed":
        path.write_text("<testsuites>", encoding="utf-8")
    elif change == "empty":
        path.write_text("<testsuites/>", encoding="utf-8")
    elif change == "environment":
        job["environment"]["runner_image"] = "different"
    elif change == "missing_environment":
        del job["environment"]["dependency_manifest_sha256"]
    elif change == "missing_collection":
        job["collection_sha256"].pop("parallel")
    elif change == "collection":
        job["collection_sha256"]["parallel"] = "4" * 64
    elif change == "cancelled":
        job["conclusion"] = "cancelled"
        job["runner_seconds"] = 7
    else:
        job["steps"]["phibench"] = "failure"
    result = audit.audit(plan, runs, reports)
    assert result["status"] == "INCONCLUSIVE"
    assert any(reason in issue for issue in result["issues"])
    assert result["observed_runner_seconds"] == (547 if change == "cancelled" else 560)


def test_a_duplicate_run_does_not_inflate_observed_cost(comparison):
    plan, runs, reports = comparison
    runs["B2"] = copy.deepcopy(runs["B1"])
    result = audit.audit(plan, runs, reports)
    assert result["status"] == "INCONCLUSIVE"
    assert "B2: run id missing or reused" in result["issues"]
    assert result["observed_runner_seconds"] == 420
