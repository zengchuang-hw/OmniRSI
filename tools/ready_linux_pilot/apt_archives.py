"""Observe apt's input archives and link those bytes to signed Ubuntu indexes."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
APT_HELPER = "/usr/lib/apt/apt-helper"


def sha256(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def paragraphs(lines):
    stanza = {}
    current = None
    for line in lines:
        if not line.strip():
            if stanza:
                yield stanza
            stanza = {}
            current = None
        elif line.startswith((" ", "\t")) and current is not None:
            stanza[current] += "\n" + line.strip()
        elif ":" in line:
            current, val = line.split(":", 1)
            stanza[current] = val.strip()
    if stanza:
        yield stanza


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, timeout=25)


def deb_rows(paths):
    for name in paths:
        file = Path(name.rstrip("\n"))
        if not file.is_absolute() or file.suffix != ".deb":
            raise ValueError("apt hook did not receive a deb path")
        stanza, = paragraphs(
            run("dpkg-deb", "-f", str(file), "Package", "Version", "Architecture")
            .decode().splitlines()
        )
        yield {
            "package": stanza["Package"],
            "version": stanza["Version"],
            "arch": stanza["Architecture"],
            "sha256": sha256(file),
        }


def package_key(row):
    return row["package"], row["version"], row["arch"], row["sha256"]


def verify_index(target, wanted, keyring):
    meta = target["MetaKey"]
    filename = Path(target["Filename"])
    suffix = "_" + meta.replace("/", "_")
    stem = filename.name.split(suffix, 1)[0]
    if not stem or not meta.endswith("/Packages") or suffix not in filename.name:
        return {}
    release = filename.with_name(stem + "_InRelease")
    if not release.is_file():
        return {}
    try:
        signed_release = run("gpgv", "--keyring", str(keyring), "--output", "-", str(release))
        checksums = next(paragraphs(signed_release.decode().splitlines()))["SHA256"]
        _, size, index_sha = next(
            (path, int(bytes_), digest)
            for digest, bytes_, path in (line.split() for line in checksums.splitlines() if line)
            if path == meta
        )
        content = run(APT_HELPER, "cat-file", str(filename))
    except (OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError):
        return {}
    if len(content) != size or hashlib.sha256(content).hexdigest() != index_sha:
        return {}
    matches = {}
    for stanza in paragraphs(content.decode("utf-8", "replace").splitlines()):
        key = tuple(stanza.get(k) for k in ("Package", "Version", "Architecture", "SHA256"))
        if key in wanted:
            matches[key] = {
                "pocket": target["Suite"],
                "component": target["Component"],
                "inrelease_sha256": sha256(release),
                "packages_sha256": index_sha,
            }
    return matches


def verify(rows):
    pending = {package_key(row) for row in rows}
    links = {}
    if pending:
        targets = paragraphs(run("apt-get", "indextargets").decode().splitlines())
        for target in targets:
            if target.get("Identifier") != "Packages" or target.get("Origin") != "Ubuntu":
                continue
            if target.get("Trusted") != "yes":
                continue
            observed = verify_index(target, pending, KEYRING)
            links.update(observed)
            pending.difference_update(observed)
            if not pending:
                break
    return [{**row, "signed_index": links.get(package_key(row))} for row in rows]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("hook", "verify"))
    parser.add_argument("records", type=Path)
    parser.add_argument("receipt", nargs="?", type=Path)
    options = parser.parse_args()
    if options.phase == "hook":
        with options.records.open("a", encoding="utf-8") as records:
            try:
                for row in deb_rows(sys.stdin):
                    records.write(json.dumps(row, sort_keys=True) + "\n")
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                records.write('{"error":"deb_read_failed"}\n')
        return
    if options.receipt is None:
        parser.error("verify requires a receipt file")
    ledger = options.records.read_text(encoding="utf-8").splitlines()
    records = [json.loads(row) for row in ledger]
    errors = sorted({row["error"] for row in records if "error" in row})
    packages = [row for row in records if "error" not in row]
    try:
        packages = verify(packages)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        errors.append("apt_index_query_failed")
        packages = [{**row, "signed_index": None} for row in packages]
    options.receipt.write_text(
        json.dumps({"packages": packages, "errors": errors}, sort_keys=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
