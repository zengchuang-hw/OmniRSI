"""Run and describe the two authorized Linux provenance probes."""

import json
import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(os.environ["RUNNER_TEMP"]) / "linux-evidence"
OUT = ROOT / "evidence"
RUNNER_BUILD_ALLOWLIST = ("20261207.23.1", "20261129.15.1")


def json_output(name, data):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps(data, sort_keys=True) + "\n", encoding="utf-8")


def git(*args):
    return subprocess.check_output(["git", *args], text=True, timeout=15).strip()


def check_context():
    m = {
        "controller": git("rev-parse", "HEAD"),
        "controller_tree": git("rev-parse", "HEAD^{tree}"),
        "source": git("rev-parse", "HEAD^"),
        "source_tree": git("rev-parse", "HEAD^^{tree}"),
        "ready_blob": git("rev-parse", "HEAD^:.github/workflows/ci-ready.yml"),
        "draft_blob": git("rev-parse", "HEAD^:.github/workflows/ci-draft.yml"),
        "runner": [os.getenv(k) for k in ("ImageOS", "ImageVersion", "RUNNER_ARCH")],
        "python": platform.python_version(),
        "run_id": os.environ["GITHUB_RUN_ID"],
        "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
    }
    checks = {
        "controller": m["controller"] == os.environ["GITHUB_SHA"],
        "runner_os": m["runner"][0] == "ubuntu26",
        "runner_build": m["runner"][1] in RUNNER_BUILD_ALLOWLIST,
        "runner_arch": m["runner"][2] == "X64",
        "python": m["python"] == "3.11.18",
        "attempt": m["attempt"] == "1",
    }
    unmet = [name for name, ok in checks.items() if not ok]
    json_output("source", {
        **m, "preconditions_met": not unmet, "unmet": unmet,
        "runner_build_allowlist": RUNNER_BUILD_ALLOWLIST,
    })
    return int(bool(unmet))


def pip_dependencies():
    report = ROOT / "pip.json"
    args = [sys.executable, "-m", "pip", "install", "-e", ".[dev]", "--report", str(report)]
    proc = subprocess.run(args, check=False)
    receipt = []
    if proc.returncode == 0:
        for entry in json.loads(report.read_bytes())["install"]:
            hashes = entry.get("download_info", {}).get("archive_info", {}).get("hashes", {})
            dist = entry["metadata"]
            receipt.append({
                "name": dist["name"], "version": dist["version"], "sha256": hashes.get("sha256"),
            })
    json_output("python", {"install_exit_code": proc.returncode, "distributions": receipt})
    return proc.returncode


def docker_evidence():
    trace = ROOT / "docker.jsonl"
    lines = trace.read_text(encoding="utf-8").splitlines() if trace.is_file() else []
    rows = [json.loads(line) for line in lines]
    builds = {r["image"]: r for r in rows if r["command"] == "build" and "image" in r}
    agents = {r["container"]: r for r in rows if r["command"] == "run"
              and r.get("container") and not r["container"].endswith("-verify")}
    commits = {r["container"]: r for r in rows if r["command"] == "commit" and "container" in r}
    verifiers = [
        r for r in rows if r["command"] == "run" and r.get("container", "").endswith("-verify")
    ]
    bindings = []
    gaps = ["grader_apt_and_python_archive_provenance"]
    for verifier in verifiers:
        agent = agents.get(verifier["container"].removesuffix("-verify"), {})
        commit = commits.get(agent.get("container"), {})
        build = builds.get(agent.get("image"), {})
        if (not build or not commit or not verifier.get("dpkg")
                or commit["source_image"] != build["image"]
                or commit["image"] != verifier["image"]):
            gaps.append("unbound_verifier_container")
        else:
            bindings.append({"base": build["base_digest"], "build": build["image"],
                             "verifier": verifier["image"], "image_manifest": build["manifest"]})
    if len(bindings) != 2:
        gaps.append("missing_noop_or_oracle_binding")
    aliases = {container: f"container-{i}" for i, container in enumerate(agents, 1)}
    for row in rows:
        if "container" in row:
            row["container"] = aliases.get(row["container"].removesuffix("-verify"), "unknown")
    json_output("phibench", {
        "unverified": sorted(set(gaps)), "bindings": bindings, "observed": rows,
    })
    return int(bool(gaps))


def main():
    command = sys.argv[1]
    if command == "check":
        return check_context()
    if command == "deps":
        return pip_dependencies()
    if command == "docker":
        return docker_evidence()
    raise SystemExit("Unknown pilot phase")


if __name__ == "__main__":
    sys.exit(main())
