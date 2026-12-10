"""Run and describe the two authorized Linux provenance probes."""

import json
import os
import platform
import shlex
import subprocess
import sys
from pathlib import Path

import apt_archives

ROOT = Path(os.environ["RUNNER_TEMP"]) / "linux-evidence"
OUT = ROOT / "evidence"
CONTROLLER = ROOT / "controller"
CHROMIUM = {"chromium": "1255", "chromium-headless-shell": "1255", "ffmpeg": "1013"}
PLAYWRIGHT_VERSION = "1.65.3"
PLAYWRIGHT_SHA256 = "e1615b0858acfc20ca2b81bfdb74a0792a5e614889f296300d222446a55a77bf"
APT_CONFIG = "/etc/apt/apt.conf.d/99-inferrsi-ready-pilot"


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
    checks = [
        m["controller"] == os.environ["GITHUB_SHA"],
        m["runner"] == ["ubuntu26", "20261207.23.1", "X64"],
        m["python"] == "3.11.18",
        m["attempt"] == "1",
    ]
    json_output("source", {**m, "preconditions_met": all(checks)})
    return 0 if all(checks) else 1


def pip_dependencies(browser):
    args = [sys.executable, "-m", "pip", "install", "-e", ".[dev]",
            "--report", str(ROOT / "pip.json")]
    if browser:
        args.append(f"playwright=={PLAYWRIGHT_VERSION}")
    proc = subprocess.run(args, check=False)
    if proc.returncode:
        json_output("python", {"install_exit_code": proc.returncode})
        return proc.returncode
    entries = json.loads((ROOT / "pip.json").read_bytes())["install"]
    receipt = []
    for entry in entries:
        hashes = entry.get("download_info", {}).get("archive_info", {}).get("hashes", {})
        dist = entry["metadata"]
        receipt.append({"name": dist["name"], "version": dist["version"],
                        "sha256": hashes.get("sha256")})
    json_output("python", {"install_exit_code": 0, "distributions": receipt})
    if browser and {"name": "playwright", "version": PLAYWRIGHT_VERSION,
                    "sha256": PLAYWRIGHT_SHA256} not in receipt:
        return 1
    return 0


def package_inventory():
    result = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n"],
        text=True, timeout=20,
    )
    return {
        tuple(line.split("\t")[:3]) for line in result.splitlines() if line.endswith("\tinstalled")
    }


def browser_inventory():
    # The Playwright distribution's default registry is ~/.cache/ms-playwright on Linux.
    registry = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "ms-playwright"
    binaries = {"chromium": "chrome-linux64/chrome",
                "chromium-headless-shell": "chrome-headless-shell-linux64/chrome-headless-shell",
                "ffmpeg": "ffmpeg-linux"}
    hashes = {}
    for name, revision in CHROMIUM.items():
        directory = registry / f"{name.replace('-', '_')}-{revision}"
        path = directory / binaries[name]
        if path.is_file() and (directory / "INSTALLATION_COMPLETE").is_file():
            hashes[name] = {"sha256": apt_archives.sha256(path), "size": path.stat().st_size}
    return hashes


def browser():
    before_apt = package_inventory()
    before_browser = browser_inventory()
    debs = ROOT / "debs.jsonl"
    debs.touch()
    archives = ROOT / "archives.jsonl"
    archives.touch()
    config = ROOT / "apt-pilot-config"
    hook = ROOT / "apt-pilot-hook"
    hook.write_text(
        "#!/bin/sh\n" + shlex.join((sys.executable, str(CONTROLLER / "apt_archives.py"),
                                   "hook", str(debs))) + "\n", encoding="utf-8",
    )
    hook.chmod(0o755)
    config.write_text(f'DPkg::Pre-Install-Pkgs {{ "{hook}"; }};\n', encoding="utf-8")
    subprocess.run(["sudo", "install", "-m", "0644", str(config), APT_CONFIG], check=True)
    try:
        env = os.environ.copy()
        env["NODE_OPTIONS"] = f"--require={CONTROLLER / 'playwright_archive.cjs'}"
        env["READY_BROWSER_ARCHIVES"] = str(archives)
        result = subprocess.run(
            [sys.executable, "-m", "playwright", "install", "--with-deps", "chromium"],
            env=env, check=False,
        )
    finally:
        subprocess.run(["sudo", "rm", "-f", APT_CONFIG], check=False)
    after_apt = package_inventory()
    after_browser = browser_inventory()
    raw_debs = [json.loads(line) for line in debs.read_text(encoding="utf-8").splitlines()]
    packages = [r for r in raw_debs if "error" not in r]
    try:
        packages = apt_archives.verify(packages)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        packages = [{**r, "signed_index": None} for r in packages]
    changed = after_apt - before_apt
    receipts = {(r["package"], r["version"], r["arch"]) for r in packages if r["signed_index"]}
    observed_browser = [
        json.loads(line) for line in archives.read_text(encoding="utf-8").splitlines()
    ]
    gaps = []
    if result.returncode:
        gaps.append("playwright_install_failed")
    if not raw_debs:
        gaps.append("apt_no_deb_transaction")
    if any("error" in r for r in raw_debs) or any(not r["signed_index"] for r in packages):
        gaps.append("apt_archive_provenance_incomplete")
    if changed - receipts:
        gaps.append("apt_changed_without_archive")
    for name, revision in CHROMIUM.items():
        matches = [r for r in observed_browser if r["name"] == name and r["revision"] == revision]
        if len(matches) != 1 or matches[0]["installed"] != after_browser.get(name):
            reason = "preinstalled" if name in before_browser else "missing_archive"
            gaps.append(f"{name}:{reason}")
    json_output("chromium", {
        "exit_code": result.returncode, "unverified": gaps, "apt_changed": sorted(changed),
        "apt_removed_or_upgraded": sorted(before_apt - after_apt), "apt_archives": packages,
        "browser_before": before_browser, "browser_after": after_browser,
        "browser_archives": observed_browser,
    })
    return result.returncode or int(bool(gaps))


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
        return pip_dependencies(len(sys.argv) == 3 and sys.argv[2] == "browser")
    if command == "browser":
        return browser()
    if command == "docker":
        return docker_evidence()
    raise SystemExit("Unknown pilot phase")


if __name__ == "__main__":
    sys.exit(main())
