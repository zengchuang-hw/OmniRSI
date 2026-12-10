"""Opt-in pytest receipt for comparing collection and subtests across Ready runs.

Load with `-p tools.ready_pytest_receipt --ready-receipt NEW.json`.
Only the pytest controller writes a receipt. Raw node IDs, parameters and
failure text stay inside pytest; the receipt contains counts and digests.
"""

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import pytest


def _sha256(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"),
    ).hexdigest()


def _nodes(nodeids):
    return {"count": len(nodeids), "sha256": _sha256(sorted(nodeids))}


def _subtest_identity(report):
    context = getattr(report, "context", None)
    if context is not None and hasattr(context, "kwargs") and hasattr(context, "msg"):
        return _sha256([report.nodeid, context.msg, context.kwargs])
    return None


def pytest_addoption(parser):
    parser.addoption("--ready-receipt", metavar="NEW.json", help="Write a Ready evidence receipt")


def pytest_configure(config):
    target = config.getoption("--ready-receipt")
    if target is None:
        return
    worker = hasattr(config, "workerinput")
    path = Path(target).absolute()
    if not worker and (path.exists() or not path.parent.is_dir()):
        raise pytest.UsageError("--ready-receipt needs a new file in an existing directory")
    config.pluginmanager.register(_Receipt(path, worker), "ready-receipt-collector")


class _Receipt:
    def __init__(self, path, worker):
        self.path = path
        self.worker = worker
        self.selected = None
        self.deselected = []
        self.worker_selected = {}
        self.worker_deselected = {}
        self.workers = set()
        self.worker_errors = 0
        self.collection_errors = 0
        self.missing_subtest_identities = 0
        self.executed = []
        self.testcases = Counter()
        self.subtests = Counter()
        self.outcomes = Counter()
        self.subtest_outcomes = Counter()

    def pytest_collection_finish(self, session):
        self.selected = _nodes([item.nodeid for item in session.items])

    def pytest_deselected(self, items):
        self.deselected.extend(item.nodeid for item in items)

    def pytest_collectreport(self, report):
        if not self.worker and report.failed:
            self.collection_errors += 1

    @pytest.hookimpl(optionalhook=True)
    def pytest_configure_node(self, node):
        self.workers.add(node.gateway.id)

    @pytest.hookimpl(optionalhook=True)
    def pytest_xdist_node_collection_finished(self, node, ids):
        self.worker_selected[node.gateway.id] = _nodes(ids)

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node, error):
        if error is not None:
            self.worker_errors += 1
        else:
            deselected = node.workeroutput.get("ready_receipt_deselected")
            if deselected is not None:
                self.worker_deselected[node.gateway.id] = deselected

    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_logreport(self, report):
        subtest = type(report).__name__.lower() == "subtestreport"
        if self.worker:
            if subtest:
                # Send the digest before xdist rebuilds the subtest context.
                report.ready_receipt_subtest_sha256 = _subtest_identity(report)
            return
        outcome = report.outcome
        if hasattr(report, "wasxfail"):
            outcome = "xfail" if report.skipped else "xpass"
        if subtest:
            identity = (
                getattr(report, "ready_receipt_subtest_sha256", None)
                if self.workers
                else _subtest_identity(report)
            )
            if isinstance(identity, str) and re.fullmatch(r"[0-9a-f]{64}", identity):
                self.subtests[(identity, outcome)] += 1
            else:
                self.missing_subtest_identities += 1
            self.subtest_outcomes[outcome] += 1
            return
        if report.when == "call" or report.when == "setup" and not report.passed:
            self.executed.append(report.nodeid)
        if report.when == "call" or not report.passed:
            self.testcases[(report.nodeid, report.when, outcome)] += 1
            self.outcomes[outcome] += 1

    def _collection(self):
        if not self.workers:
            return self.selected, _nodes(self.deselected)
        if self.workers != self.worker_selected.keys() or self.workers != (
            self.worker_deselected.keys()
        ):
            return None, None
        first = min(self.workers)
        selected, deselected = self.worker_selected[first], self.worker_deselected[first]
        if all(info == selected for info in self.worker_selected.values()) and all(
            info == deselected for info in self.worker_deselected.values()
        ):
            return selected, deselected
        return None, None

    @pytest.hookimpl(tryfirst=True)
    def pytest_sessionfinish(self, session, exitstatus):
        if self.worker:
            session.config.workeroutput["ready_receipt_deselected"] = _nodes(self.deselected)
            return
        selected, deselected = self._collection()
        executed = _nodes(self.executed)
        reasons = []
        if selected is None:
            reasons.append("collection_evidence_missing_or_inconsistent")
        elif not selected["count"] or selected != executed:
            reasons.append("selected_execution_mismatch")
        if self.collection_errors:
            reasons.append("collection_error")
        if self.worker_errors:
            reasons.append("worker_error")
        if self.missing_subtest_identities:
            reasons.append("subtest_identity_missing_or_invalid")
        if exitstatus != 0:
            reasons.append("pytest_exit_nonzero")
        payload = {
            "schema_version": 1,
            "pytest_version": pytest.__version__,
            "status": "incomplete" if reasons else "complete",
            "reasons": reasons,
            "pytest_exit": int(exitstatus),
            "workers": len(self.workers),
            "selected": selected,
            "deselected": deselected,
            "executed": executed,
            "collection_errors": self.collection_errors,
            "collection_sha256": _sha256([selected, deselected]) if selected else None,
            "testcase_sha256": _sha256(sorted(self.testcases.items())),
            "testcase_outcomes": dict(self.outcomes),
            "subtests_sha256": (
                None if self.missing_subtest_identities else _sha256(sorted(self.subtests.items()))
            ),
            "missing_subtest_identities": self.missing_subtest_identities,
            "subtest_outcomes": dict(self.subtest_outcomes),
        }
        with self.path.open("x", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
