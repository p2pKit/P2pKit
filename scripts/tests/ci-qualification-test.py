#!/usr/bin/env python3
"""Synthetic original API/artifact fixtures; no service or private evidence."""
import copy
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock
import zipfile

SPEC = importlib.util.spec_from_file_location("qualification", Path(__file__).parents[1] / "ci_qualification.py")
Q = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(Q)
SOURCE, TREE, VERSION = "1" * 40, "2" * 40, "0.8.0-rc1"
NOW = Q.timestamp("2026-09-20T15:00:00Z")
CREATED, EXPIRES = "2026-09-15T10:15:00Z", "2026-09-29T10:15:00Z"


def zip_bytes(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
    return output.getvalue()


class Api:
    def __init__(self):
        self.data, self.collections, self.files = {}, {}, {}
    def json(self, path):
        return copy.deepcopy(self.data[path])
    def pages(self, path, key=None):
        return copy.deepcopy(self.collections[path])
    def download(self, artifact, path):
        with path.open("xb") as stream:
            stream.write(self.files[artifact["id"]])


class Fixture:
    def __init__(self, api=None):
        self.api = api or Api()
        a = self.api
        self.run = {"id": 300, "run_attempt": 1, "run_started_at": "2026-09-15T10:00:00Z",
                    "path": Q.WORKFLOW, "head_sha": SOURCE,
                    "event": "push", "head_branch": "main", "workflow_id": 77,
                    "repository": {"full_name": Q.REPOSITORY}, "head_repository": {"full_name": Q.REPOSITORY},
                    "status": "completed", "conclusion": "failure"}
        a.data["/actions/runs/300"] = self.run
        a.data["/actions/runs/300/attempts/1"] = self.run
        a.data["/actions/workflows/ci.yml"] = {"id": 77, "path": Q.WORKFLOW}
        a.data["/git/commits/" + SOURCE] = {"sha": SOURCE, "tree": {"sha": TREE}, "parents": []}
        a.collections["/actions/workflows/ci.yml/runs?branch=main&head_sha=" + SOURCE] = [self.run]
        self.jobs = [{"id": 10000 + i, "name": component + " / Execute component", "run_id": 300,
                      "run_attempt": 1, "head_sha": SOURCE, "status": "completed", "conclusion": "success",
                      "runner_id": 50 + i, "runner_name": "GitHub Actions " + str(50 + i),
                      "runner_group_id": 0, "runner_group_name": "GitHub Actions", "labels": [Q.RUNNERS[component]],
                      "created_at": "2026-09-15T10:00:01Z",
                      "steps": [{"name": "Execute genuine tests", "number": 1, "status": "completed", "conclusion": "success",
                                 "started_at": "2026-09-15T10:02:00Z", "completed_at": "2026-09-15T10:14:00Z"}],
                      "started_at": "2026-09-15T10:01:00Z", "completed_at": "2026-09-15T10:20:00Z"}
                     for i, component in enumerate(Q.COMPONENTS)]
        self.jobs.append({**self.jobs[0], "id": 10100, "name": Q.QUALIFY_JOB,
                          "started_at": "2026-09-15T10:21:00Z", "completed_at": "2026-09-15T10:30:00Z"})
        a.collections["/actions/runs/300/attempts/1/jobs"] = self.jobs
        a.collections["/actions/runs/300/jobs?filter=all"] = list(self.jobs)
        self.artifacts = a.collections["/actions/runs/300/artifacts"] = []
        self.manifests = {}
        for i, (component, (platform, arch)) in enumerate(Q.COMPONENTS.items()):
            cipher = b"SYNTHETIC CIPHERTEXT NOT PRIVATE EVIDENCE:" + component.encode()
            manifest = {"schema": 1, "component": component, "source": {"commit": SOURCE, "tree": TREE, "version": VERSION},
                        "github": {"repository": Q.REPOSITORY, "runId": "300", "runAttempt": "1",
                                   "workflowPath": Q.WORKFLOW, "workflowSha": SOURCE, "jobId": "run"},
                        "host": {"platform": platform, "arch": arch, "runnerEnvironment": "github-hosted"},
                        "timing": {"startedAt": "2026-09-15T10:02:00Z", "completedAt": "2026-09-15T10:14:00Z"},
                        "tools": {"python": {"version": "3.12", "executableSha256": "a" * 64}},
                        "command": {"sha256": "b" * 64},
                        "outcome": {"exitCode": 0, "timedOut": False, "cleanupKnown": True, "stage": "COMMAND", "code": "PASS"},
                        "privateArchive": {"sha256": "c" * 64, "bytes": 100}, "reports": [],
                        "ciphertext": {"sha256": hashlib.sha256(cipher).hexdigest(), "bytes": len(cipher),
                                       "recipientFingerprint": "D" * 40}}
            if platform == "Darwin":
                manifest["outcome"].update(ownershipBoundary="GITHUB_HOSTED_DARWIN_MARKER_DOMAIN_V1",
                                           outsideDomainObservations=0)
            if component in ("consumers", "macos-shared"):
                manifest["tools"]["xcode"] = {"version": "26.3", "executableSha256": "e" * 64}
            self.manifests[component] = manifest
            self.artifact(5000 + i, f"ci-evidence-{component}-300-1",
                          zip_bytes({"manifest.json": Q.encoded(manifest), "evidence.tar.gz.gpg": cipher}))
        for i, (_, (_, _, prefix)) in enumerate(Q.APPLICATIONS.items(), 1):
            self.artifact(i, prefix + "-300-1", b"synthetic application bundle " + str(i).encode())

    def artifact(self, identifier, name, raw, created=CREATED):
        item = {"id": identifier, "name": name, "expired": False, "created_at": created, "expires_at": EXPIRES,
                "size_in_bytes": len(raw), "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
                "workflow_run": {"id": 300, "head_sha": SOURCE, "head_branch": "main"}}
        self.artifacts[:] = [old for old in self.artifacts if old["id"] != identifier] + [item]
        self.api.data[f"/actions/artifacts/{identifier}"] = item
        self.api.files[identifier] = raw
        return item

    def selection(self):
        return Q.collect(self.api, SOURCE, 300, 1)

    def qualify(self):
        document = Q.aggregate(self.api, self.selection())
        self.artifact(8001, f"ci-qualification-{SOURCE}-300-1", zip_bytes({"qualification.json": Q.encoded(document)}),
                      "2026-09-15T10:29:00Z")
        return document


class QualificationTests(unittest.TestCase):
    def setUp(self):
        clock = mock.patch.object(Q.time, "time", return_value=NOW); clock.start(); self.addCleanup(clock.stop)
        self.f = Fixture(); self.api = self.f.api

    def test_successful_selected_jobs_admitted_even_if_whole_matrix_failed(self):
        result = self.f.qualify()
        actual, binding = Q.load_qualification(self.api, SOURCE)
        self.assertEqual(result, actual)
        self.assertEqual(14, len(actual["components"]))
        self.assertEqual(4, len(actual["applications"]))
        self.assertEqual(8001, binding["artifactId"])
        self.assertEqual("failure", self.f.run["conclusion"])

    def test_supported_cli_components_missing_wrong_runner_or_arch_cannot_qualify(self):
        for component in ("consumers", "macos-shared"):
            self.assertEqual(Q.COMPONENTS[component], ('Linux', 'x86_64'))
            self.assertEqual(Q.RUNNERS[component], 'ubuntu-24.04')
            selection = self.f.selection()
            missing = {**selection, 'components': [row for row in selection['components'] if row['component'] != component]}
            with self.assertRaisesRegex(Q.AdmissionError, 'Missing/duplicate required components'):
                Q.aggregate(self.api, missing)
            job = next(row for row in self.f.jobs if row['name'] == component + ' / Execute component')
            for labels in (['macos-14'], ['macos-26'], ['macos-latest'], ['ubuntu-24.04', 'self-hosted']):
                with mock.patch.dict(job, {'labels': labels}), self.assertRaisesRegex(Q.AdmissionError, 'runner labels'):
                    Q.aggregate(self.api, selection)
            for group, change in (('host', {'arch': 'arm64'}), ('tools', {})):
                manifests = copy.deepcopy(self.f.manifests)
                if group == 'host':
                    manifests[component][group].update(change)
                else:
                    manifests[component][group] = change
                with self.subTest(group=group, change=change), self.assertRaises(Q.AdmissionError):
                    Q.aggregate(self.api, selection, manifests=manifests)

    def test_missing_duplicate_and_unknown_components_refuse(self):
        original = self.f.selection()
        for rows in (original["components"][:-1], original["components"] + original["components"][:1],
                     [{**row, "component": "fake"} if i == 0 else row for i, row in enumerate(original["components"])]):
            with self.subTest(rows=len(rows)), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, {**original, "components": rows})

    def test_optional_diagnostics_cannot_replace_or_extend_qualification(self):
        self.assertEqual(len(Q.COMPONENTS), 14)
        for name in ('bundle-diagnostic', 'jmdns-diagnostic', 'published-consumers-diagnostic', 'consumers-pom-diagnostic', 'apple-keyboard-diagnostic'):
            self.assertNotIn(name, Q.COMPONENTS)
            original = self.f.selection()
            diagnostic = {**original['components'][-1], 'component': name}
            for rows in (original['components'] + [diagnostic],
                         [diagnostic if row['component'] == 'compatibility' else row for row in original['components']],
                         [diagnostic]):
                with self.subTest(name=name, count=len(rows)), self.assertRaisesRegex(Q.AdmissionError, 'Missing/duplicate required components'):
                    Q.aggregate(self.api, {**original, 'components': rows})
            manifests = copy.deepcopy(self.f.manifests)
            manifests['compatibility']['component'] = name
            with self.assertRaisesRegex(Q.AdmissionError, 'Evidence schema/component differs'):
                Q.aggregate(self.api, original, manifests=manifests)

    def test_failed_skipped_cancelled_unassigned_or_wrong_source_job_refuse(self):
        job = self.f.jobs[0]
        for change in ({"conclusion": "failure"}, {"conclusion": "skipped"}, {"conclusion": "cancelled"},
                       {"status": "in_progress"}, {"runner_id": None}, {"head_sha": "f" * 40}, {"run_attempt": 2}):
            old = dict(job); job.update(change)
            with self.subTest(change=change), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, self.f.selection())
            job.clear(); job.update(old)

    def test_source_workflow_repository_branch_and_attempt_mismatch_refuse(self):
        for change in ({"head_sha": "f" * 40}, {"path": ".github/workflows/evil.yml"}, {"workflow_id": 88},
                       {"repository": {"full_name": "fork/project"}}, {"head_branch": "candidate"}, {"run_attempt": 2}):
            old = dict(self.f.run); self.f.run.update(change)
            with self.subTest(change=change), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, self.f.selection(), require_main=True)
            self.f.run.clear(); self.f.run.update(old)

    def test_expired_digest_wrong_run_timestamp_and_arch_refuse(self):
        artifact = self.api.data["/actions/artifacts/5000"]
        selection = self.f.selection()
        for change in ({"expired": True}, {"digest": "sha256:" + "f" * 64},
                       {"created_at": "2026-09-15T10:25:00Z"}, {"expires_at": "2026-09-19T10:15:00Z"},
                       {"expires_at": "2026-09-29T10:16:01Z"},
                       {"workflow_run": {"id": 301, "head_sha": SOURCE, "head_branch": "main"}}):
            old = dict(artifact); artifact.update(change)
            with self.subTest(change=change), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, selection)
            artifact.clear(); artifact.update(old)
        # Allow minor GitHub Artifact API finalizer jitter (e.g. +2s between created_at and expires_at).
        old = dict(artifact); artifact.update({"expires_at": "2026-09-29T10:15:02Z"})
        self.assertEqual(len(Q.aggregate(self.api, selection)["components"]), 14)
        artifact.clear(); artifact.update(old)
        manifests = copy.deepcopy(self.f.manifests)
        manifests["apple-x64"]["host"]["arch"] = "arm64"
        with self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, selection, manifests=manifests)

    def test_manifest_failure_incomplete_mixed_tree_and_bool_types_refuse(self):
        for group, change in (("outcome", {"exitCode": False}), ("outcome", {"cleanupKnown": False}),
                              ("outcome", {"timedOut": True}), ("source", {"tree": "f" * 40}),
                              ("github", {"runAttempt": True}), ("host", {"runnerEnvironment": "self-hosted"})):
            manifests = copy.deepcopy(self.f.manifests); manifests["source"][group].update(change)
            with self.subTest(group=group, change=change), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, self.f.selection(), manifests=manifests)

    def test_darwin_boundary_is_required_and_observation_count_is_not_foreign_exit_proof(self):
        darwin_components = {**Q.COMPONENTS, "desktop-macos": ("Darwin", "arm64")}
        with mock.patch.dict(Q.COMPONENTS, darwin_components, clear=True):
            selection = self.f.selection()
            base_manifests = copy.deepcopy(self.f.manifests)
            base_manifests["desktop-macos"]["host"] = {
                "platform": "Darwin", "arch": "arm64", "runnerEnvironment": "github-hosted",
            }
            base_manifests["desktop-macos"]["outcome"].update(
                ownershipBoundary="GITHUB_HOSTED_DARWIN_MARKER_DOMAIN_V1",
                outsideDomainObservations=52,
            )
            self.assertEqual(len(Q.aggregate(self.api, selection, manifests=base_manifests)["components"]), 14)
            for field, value in (("ownershipBoundary", None), ("ownershipBoundary", "STRICT_OLD_SCOPE"),
                                 ("outsideDomainObservations", None), ("outsideDomainObservations", True),
                                 ("outsideDomainObservations", -1), ("outsideDomainObservations", 1_000_001),
                                 ("cleanupKnown", False), ("code", "CLEANUP"), ("exitCode", 1)):
                with self.subTest(field=field, value=value):
                    manifests = copy.deepcopy(base_manifests)
                    if value is None:
                        manifests["desktop-macos"]["outcome"].pop(field)
                    else:
                        manifests["desktop-macos"]["outcome"][field] = value
                    with self.assertRaises(Q.AdmissionError):
                        Q.aggregate(self.api, selection, manifests=manifests)

    def test_application_cannot_be_from_different_attempt_or_component(self):
        for change in ({"runAttempt": 2}, {"runId": 999}, {"artifactId": 5000}, {"platform": "unknown"}):
            selection = self.f.selection(); selection["applications"][0].update(change)
            with self.subTest(change=change), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, selection)

    def test_actual_archive_ciphertext_digest_and_extra_members_refuse(self):
        artifact = self.api.data["/actions/artifacts/5000"]
        for files in ({"manifest.json": Q.encoded(self.f.manifests["source"]), "evidence.tar.gz.gpg": b"wrong"},
                      {"manifest.json": Q.encoded(self.f.manifests["source"]), "private.log": b"do not publish"}):
            replacement = self.f.artifact(5000, artifact["name"], zip_bytes(files))
            with self.assertRaises(Q.AdmissionError):
                Q.read_archive(self.api, replacement, evidence=True)

    def test_qualification_ambiguity_never_selects_latest_and_bound_record_rechecks(self):
        self.f.qualify(); original, binding = Q.load_qualification(self.api, SOURCE)
        self.f.artifact(8002, f"ci-qualification-{SOURCE}-300-1", self.api.files[8001], "2026-09-15T10:29:00Z")
        with self.assertRaises(Q.AdmissionError):
            Q.load_qualification(self.api, SOURCE)
        self.assertEqual(original, Q.load_qualification(self.api, SOURCE, binding)[0])
        with mock.patch.dict(os.environ, {"RELEASE_QUALIFICATION_BINDING": Q.encoded(binding).decode()}):
            self.assertEqual(original, Q.load_qualification(self.api, SOURCE)[0])
        with mock.patch.dict(os.environ, {"RELEASE_QUALIFICATION_BINDING": "invalid"}):
            # An already frozen selection is never changed by later repository variables.
            self.assertEqual(original, Q.load_qualification(self.api, SOURCE, binding)[0])
        self.f.jobs[0]["conclusion"] = "failure"
        with self.assertRaises(Q.AdmissionError):
            Q.load_qualification(self.api, SOURCE, binding)

    def test_successful_older_attempt_artifact_not_relabelled_as_new_attempt(self):
        self.f.qualify()
        self.api.data["/actions/runs/300"] = {**self.f.run, "run_attempt": 2, "conclusion": "failure"}
        result, _ = Q.load_qualification(self.api, SOURCE)
        self.assertEqual(1, result["components"][0]["run"]["attempt"])
        selection = copy.deepcopy(result["selection"]); selection["components"][0]["runAttempt"] = 2
        self.api.data["/actions/runs/300/attempts/2"] = self.api.data["/actions/runs/300"]
        self.api.collections["/actions/runs/300/attempts/2/jobs"] = self.f.jobs
        with self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, selection)

    def test_pr_synthetic_merge_is_distinct_from_service_head_and_cannot_publish(self):
        head, base = "a" * 40, "b" * 40
        self.f.run.update(event="pull_request", head_sha=head, head_branch="topic",
            repository={"full_name": Q.REPOSITORY, "id": 42}, head_repository={"full_name": Q.REPOSITORY, "id": 42},
            pull_requests=[{"number": 2, "head": {"sha": head, "repo": {"id": 42}},
                            "base": {"sha": base, "ref": "main", "repo": {"id": 42}}}])
        commit = self.api.data["/git/commits/" + SOURCE]
        commit["parents"] = [{"sha": base}, {"sha": head}]
        for job in self.f.jobs:
            job["head_sha"] = head
        for artifact in self.f.artifacts:
            artifact["workflow_run"].update(head_sha=head, head_branch="topic")
        result = Q.aggregate(self.api, self.f.selection())
        self.assertEqual(SOURCE, result["source"]["commit"])
        self.assertEqual(head, result["applications"][0]["producer"]["serviceHead"])
        with self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, self.f.selection(), require_main=True)
        commit["parents"].reverse()
        with self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, self.f.selection())

    def stale_pr_fixture(self):
        # Synthetic API reproduction: the embedded PR base can predate the
        # actual merge parent. This fixture is not service qualification.
        head, actual_base, recorded_base, main = (letter * 40 for letter in "abcd")
        self.f.run.update(event="pull_request", head_sha=head, head_branch="topic",
            repository={"full_name": Q.REPOSITORY, "id": 42}, head_repository={"full_name": Q.REPOSITORY, "id": 42},
            pull_requests=[{"number": 2, "head": {"sha": head, "repo": {"id": 42}},
                            "base": {"sha": recorded_base, "ref": "main", "repo": {"id": 42}}}])
        self.api.data["/git/commits/" + SOURCE]["parents"] = [{"sha": actual_base}, {"sha": head}]
        self.api.data["/git/ref/heads/main"] = {
            "ref": "refs/heads/main", "object": {"type": "commit", "sha": main}}
        for base, tip in ((recorded_base, actual_base), (actual_base, main)):
            self.api.data[f"/compare/{base}...{tip}"] = {
                "status": "ahead", "base_commit": {"sha": base}, "merge_base_commit": {"sha": base}}
        for job in self.f.jobs:
            job["head_sha"] = head
        for artifact in self.f.artifacts:
            artifact["workflow_run"].update(head_sha=head, head_branch="topic")
        return head, actual_base, recorded_base, main

    def test_stale_pr_base_admits_only_original_merge_bound_to_main_ancestry(self):
        head, actual_base, recorded_base, main = self.stale_pr_fixture()
        selection = self.f.selection()
        result = Q.aggregate(self.api, selection)
        self.assertEqual({"commit": SOURCE, "tree": TREE, "version": VERSION}, result["source"])
        self.assertEqual(14, len(result["components"]))
        self.assertEqual(4, len(result["applications"]))
        for component in result["components"]:
            self.assertEqual(SOURCE, component["manifest"]["source"]["commit"])
            self.assertEqual(SOURCE, component["manifest"]["github"]["workflowSha"])
            self.assertEqual(head, component["run"]["serviceHead"])
        self.assertTrue(all(app["producer"]["serviceHead"] == head for app in result["applications"]))
        with self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, selection, require_main=True)

    def test_stale_pr_base_accepts_actual_base_equal_to_current_main(self):
        head, actual_base, recorded_base, _ = self.stale_pr_fixture()
        self.api.data["/git/ref/heads/main"]["object"]["sha"] = actual_base
        # Equality needs no compare request; this endpoint is absent from Api.
        result = Q.aggregate(self.api, self.f.selection())
        self.assertEqual(SOURCE, result["source"]["commit"])
        self.assertTrue(all(row["run"]["serviceHead"] == head for row in result["components"]))

    def test_stale_pr_base_refuses_unbound_comparisons_and_originals(self):
        head, actual_base, recorded_base, main = self.stale_pr_fixture()
        selection = self.f.selection()
        for base, tip in ((recorded_base, actual_base), (actual_base, main)):
            path = f"/compare/{base}...{tip}"
            for field, value in (("status", "diverged"), ("status", "behind"), ("status", "identical"),
                                 ("status", None),
                                 ("base_commit", {"sha": "e" * 40}),
                                 ("merge_base_commit", {"sha": "e" * 40}),
                                 ("base_commit", {}), ("merge_base_commit", {})):
                with self.subTest(path=path, field=field, value=value), \
                        mock.patch.dict(self.api.data[path], {field: value}), \
                        self.assertRaises(Q.AdmissionError):
                    Q.aggregate(self.api, selection)
        ref = self.api.data["/git/ref/heads/main"]
        for change in ({"ref": "refs/heads/other"},
                       {"object": {"type": "blob", "sha": main}},
                       {"object": {"type": "commit", "sha": "not-a-sha"}}):
            with self.subTest(change=change), mock.patch.dict(ref, change), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, selection)
        self.api.data[f"/compare/{actual_base}...{'e' * 40}"] = {
            "status": "diverged", "base_commit": {"sha": actual_base},
            "merge_base_commit": {"sha": recorded_base}}
        with mock.patch.dict(ref["object"], {"sha": "e" * 40}), self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, selection)
        merge = self.api.data["/git/commits/" + SOURCE]
        for parents in ([], [{"sha": actual_base}], [{"sha": head}, {"sha": actual_base}],
                        [{"sha": actual_base}, {"sha": head}, {"sha": recorded_base}],
                        [{"sha": "invalid"}, {"sha": head}], [{"sha": actual_base}, {"sha": "e" * 40}]):
            with self.subTest(parents=parents), mock.patch.dict(merge, {"parents": parents}), \
                    self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, selection)
        for change in ({"sha": head}, {"tree": {"sha": "e" * 40}}):
            with self.subTest(change=change), mock.patch.dict(merge, change), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, selection)
        pull = self.f.run["pull_requests"][0]
        for original in (pull["base"], pull["head"]):
            with mock.patch.dict(original, {"repo": {"id": 999}}), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, selection)
        with mock.patch.dict(self.f.jobs[0], {"head_sha": "e" * 40}), self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, selection)
        artifact = self.api.data["/actions/artifacts/5000"]
        with mock.patch.dict(artifact, {"digest": "sha256:" + "e" * 64}), self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, selection)
        for section, key in (("source", "commit"), ("github", "workflowSha")):
            manifests = copy.deepcopy(self.f.manifests)
            manifests[next(iter(Q.COMPONENTS))][section][key] = head
            with self.subTest(section=section, key=key), self.assertRaises(Q.AdmissionError):
                Q.aggregate(self.api, selection, manifests=manifests)

    def test_wrong_actual_runner_environment_or_canonical_tree_refuse(self):
        self.f.jobs[0]["labels"] = ["self-hosted", "ubuntu-24.04"]
        with self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, self.f.selection())

        self.f.jobs[0]["labels"] = ["ubuntu-24.04"]
        self.api.data["/git/commits/" + SOURCE]["tree"]["sha"] = "f" * 40
        with self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, self.f.selection())

    def test_independent_successful_component_attempts_can_be_combined(self):
        selection = self.f.selection()
        component = "jvm-windows"
        row = next(item for item in selection["components"] if item["component"] == component)
        run = {**self.f.run, "id": 301, "run_attempt": 2, "conclusion": "cancelled"}
        self.api.data["/actions/runs/301"] = run
        self.api.data["/actions/runs/301/attempts/2"] = run
        job = {**next(job for job in self.f.jobs if job["name"].startswith(component + " /")),
               "run_id": 301, "run_attempt": 2, "id": 11000}
        self.api.collections["/actions/runs/301/attempts/2/jobs"] = [job]
        manifest = copy.deepcopy(self.f.manifests[component])
        manifest["github"].update(runId="301", runAttempt="2")
        cipher = b"SYNTHETIC CIPHERTEXT NOT PRIVATE EVIDENCE:" + component.encode()
        item = self.f.artifact(6000, f"ci-evidence-{component}-301-2",
                             zip_bytes({"manifest.json": Q.encoded(manifest), "evidence.tar.gz.gpg": cipher}))
        item["workflow_run"]["id"] = 301
        row.update(runId=301, runAttempt=2, artifactId=6000, digest=item["digest"])
        result = Q.aggregate(self.api, selection)
        selected = next(item for item in result["components"] if item["component"] == component)
        self.assertEqual((301, 2), (selected["run"]["id"], selected["run"]["attempt"]))

    def test_duplicate_json_and_missing_archive_identity_refuse(self):
        with self.assertRaises(Q.AdmissionError):
            Q.parsed(b'{"schema":1,"schema":1}')
        with self.assertRaises(Q.AdmissionError):
            Q.integer(True)

    def retry(self, component=None):
        """Model a real new execution; copy_rows adds GitHub carried-forward rows."""
        run = {**self.f.run, "run_attempt": 2, "run_started_at": "2026-09-15T10:30:00Z",
               "status": "in_progress", "conclusion": None}
        self.api.data["/actions/runs/300"] = run
        self.api.data["/actions/runs/300/attempts/2"] = run
        name = Q.QUALIFY_JOB if component is None else component + " / Execute component"
        original = next(job for job in self.f.jobs if job["name"] == name)
        job = {**copy.deepcopy(original), "id": original["id"] + 1000, "run_attempt": 2,
               "created_at": "2026-09-15T10:30:01Z", "started_at": "2026-09-15T10:31:00Z",
               "completed_at": "2026-09-15T10:50:00Z"}
        job["steps"][0].update(started_at="2026-09-15T10:32:00Z", completed_at="2026-09-15T10:44:00Z")
        self.api.collections["/actions/runs/300/attempts/2/jobs"] = [job]
        self.api.collections["/actions/runs/300/jobs?filter=all"].append(job)
        if component is not None:
            manifest = copy.deepcopy(self.f.manifests[component])
            manifest["github"]["runAttempt"] = "2"
            manifest["timing"].update(startedAt="2026-09-15T10:32:00Z", completedAt="2026-09-15T10:44:00Z")
            cipher = b"SYNTHETIC RETRY CIPHERTEXT NOT PRIVATE EVIDENCE"
            manifest["ciphertext"].update(bytes=len(cipher), sha256=hashlib.sha256(cipher).hexdigest())
            self.f.artifact(9000, f"ci-evidence-{component}-300-2",
                            zip_bytes({"manifest.json": Q.encoded(manifest), "evidence.tar.gz.gpg": cipher}),
                            "2026-09-15T10:45:00Z")
            for _, (owner, _, prefix) in Q.APPLICATIONS.items():
                if owner == component:
                    self.f.artifact(9001, prefix + "-300-2", b"synthetic retried application bundle",
                                    "2026-09-15T10:45:00Z")
        return job

    def copy_rows(self, attempt=2, *, except_component=None):
        """Observed GitHub shape: new IDs/attempt/creation, unchanged execution."""
        run = {**self.api.data["/actions/runs/300"], "run_attempt": attempt,
               "run_started_at": "2026-09-15T10:30:00Z" if attempt == 2 else "2026-09-15T11:00:00Z"}
        self.api.data["/actions/runs/300"] = run
        self.api.data[f"/actions/runs/300/attempts/{attempt}"] = run
        all_jobs = self.api.collections["/actions/runs/300/jobs?filter=all"]
        current = self.api.collections.setdefault(f"/actions/runs/300/attempts/{attempt}/jobs", [])
        copies = {}
        for component in Q.COMPONENTS:
            if component == except_component:
                continue
            old = max((job for job in all_jobs if job['name'] == component + ' / Execute component'),
                      key=lambda job: job['run_attempt'])
            copied = {**copy.deepcopy(old), "id": old["id"] + 10000, "run_attempt": attempt,
                      "runner_group_id": None,
                      "created_at": "2026-09-15T10:30:05Z" if attempt == 2 else "2026-09-15T11:00:05Z"}
            current.append(copied); all_jobs.append(copied)
            copies[component] = copied
        return copies

    def test_real_shaped_qualifier_only_copies_keep_all_original_ids_and_attempts(self):
        original = self.f.selection()
        self.retry()
        copies = self.copy_rows()
        self.assertEqual(len(copies), 14)
        self.assertTrue(all(job['runner_group_id'] is None for job in copies.values()))
        selected = Q.collect(self.api, SOURCE, 300, 2)
        self.assertEqual(selected, original)
        document = Q.aggregate(self.api, selected)
        self.assertEqual(len(document['components']), 14)
        self.assertEqual(len(document['applications']), 4)
        self.assertTrue(all(row['job']['id'] < 20000 for row in document['components']))

    def test_real_shaped_partial_retry_uses_new_application_with_copied_siblings(self):
        self.retry('desktop-windows')
        self.copy_rows(except_component='desktop-windows')
        selected = Q.collect(self.api, SOURCE, 300, 2)
        self.assertEqual({row['component']: row['runAttempt'] for row in selected['components']},
                         {name: 2 if name == 'desktop-windows' else 1 for name in Q.COMPONENTS})
        document = Q.aggregate(self.api, selected)
        windows = next(row for row in document['applications'] if row['platform'] == 'windows')
        self.assertEqual((windows['id'], windows['producer']['attempt']), (9001, 2))
        self.f.artifacts[:] = [row for row in self.f.artifacts if row['id'] != 9000]
        with self.assertRaisesRegex(Q.AdmissionError, 'Missing/ambiguous exact-attempt artifact'):
            Q.collect(self.api, SOURCE, 300, 2)

    def test_consecutive_copies_follow_each_immediate_original_attempt(self):
        original = self.f.selection()
        self.retry(); self.copy_rows(); self.copy_rows(3)
        self.assertEqual(Q.collect(self.api, SOURCE, 300, 3), original)

    def test_copies_cannot_skip_intervening_failed_or_different_execution(self):
        for change in ({'conclusion': 'failure'}, {'runner_id': 9876}, {'steps': []}):
            self.f = Fixture(); self.api = self.f.api
            self.retry(); second = self.copy_rows(); self.copy_rows(3)
            second['source'].update(change)
            with self.subTest(change=change), self.assertRaises(Q.AdmissionError):
                Q.collect(self.api, SOURCE, 300, 3)

    def test_copy_requires_exact_nonempty_execution_identity_and_attempt_chronology(self):
        for change in ({'steps': []}, {'steps': None}, {'runner_id': 12345}, {'runner_name': 'different'},
                       {'runner_group_name': 'different'}, {'labels': ['ubuntu-24.04', 'different']},
                       {'head_sha': 'f' * 40}, {'started_at': '2026-09-15T10:02:00Z'},
                       {'completed_at': '2026-09-15T10:19:00Z'}, {'created_at': '2026-09-15T10:10:00Z'},
                       {'created_at': '2026-09-15T10:29:59Z'}, {'created_at': None}):
            self.f = Fixture(); self.api = self.f.api
            self.retry(); copies = self.copy_rows(); copies['source'].update(change)
            with self.subTest(change=change), self.assertRaises(Q.AdmissionError):
                Q.collect(self.api, SOURCE, 300, 2)
        self.f = Fixture(); self.api = self.f.api
        self.retry(); copies = self.copy_rows()
        copies['source']['steps'][0]['name'] = 'different execution'
        with self.assertRaisesRegex(Q.AdmissionError, 'immediate predecessor'):
            Q.collect(self.api, SOURCE, 300, 2)
        self.api.data['/actions/runs/300/attempts/2']['run_started_at'] = 'invalid'
        with self.assertRaisesRegex(Q.AdmissionError, 'Invalid UTC timestamp'):
            Q.collect(self.api, SOURCE, 300, 2)

    def test_copy_cannot_use_orphan_ambiguous_or_changed_original_metadata(self):
        self.retry(); copies = self.copy_rows()
        history = self.api.collections['/actions/runs/300/jobs?filter=all']
        original = history.pop(0)
        with self.assertRaisesRegex(Q.AdmissionError, 'lacks original execution'):
            Q.collect(self.api, SOURCE, 300, 2)
        history.insert(0, original)
        history.append({**original, 'id': original['id'] + 1})
        with self.assertRaisesRegex(Q.AdmissionError, 'Ambiguous carried-forward predecessor'):
            Q.collect(self.api, SOURCE, 300, 2)
        history.pop()
        actual = self.api.collections['/actions/runs/300/attempts/2/jobs']
        index = actual.index(copies['source'])
        actual[index] = {**copy.deepcopy(copies['source']), 'runner_name': 'changed original'}
        with self.assertRaisesRegex(Q.AdmissionError, 'history differs from its original job'):
            Q.collect(self.api, SOURCE, 300, 2)

    def test_failed_job_retry_reuses_untouched_originals_and_pairs_rebuilt_application(self):
        self.retry("desktop-windows")
        selection = Q.collect(self.api, SOURCE, 300, 2)
        self.assertEqual({row["component"]: row["runAttempt"] for row in selection["components"]},
                         {component: 2 if component == "desktop-windows" else 1 for component in Q.COMPONENTS})
        self.assertEqual({row["platform"]: row["runAttempt"] for row in selection["applications"]},
                         {"android": 1, "linux": 1, "windows": 2, "macos": 1})
        document = Q.aggregate(self.api, selection)
        self.assertEqual(14, len(document["components"]))
        self.assertEqual(4, len(document["applications"]))
        windows = next(row for row in document["applications"] if row["platform"] == "windows")
        self.assertEqual(9001, windows["id"])
        self.assertEqual(2, windows["producer"]["attempt"])

    def test_qualifier_only_retry_reuses_all_unchanged_component_attempts(self):
        original = self.f.selection()
        self.retry()
        selected = Q.collect(self.api, SOURCE, 300, 2)
        self.assertEqual(original, selected)
        self.assertEqual(14, len(Q.aggregate(self.api, selected)["components"]))

    def test_latest_failed_skipped_cancelled_or_incomplete_execution_never_falls_back(self):
        job = self.retry("desktop-windows")
        for status, conclusion in (("completed", "failure"), ("completed", "skipped"),
                                   ("completed", "cancelled"), ("completed", "timed_out"),
                                   ("queued", None), ("in_progress", None)):
            job.update(status=status, conclusion=conclusion)
            with self.subTest(status=status, conclusion=conclusion), self.assertRaisesRegex(
                    Q.AdmissionError, "Latest component execution failed, skipped or is incomplete"):
                Q.collect(self.api, SOURCE, 300, 2)

    def test_retry_missing_or_duplicate_job_and_missing_paired_artifact_refuse(self):
        job = self.retry("desktop-windows")
        all_jobs = self.api.collections["/actions/runs/300/jobs?filter=all"]
        all_jobs.append({**job, "id": job["id"] + 1000})
        with self.assertRaisesRegex(Q.AdmissionError, "Ambiguous latest component execution"):
            Q.collect(self.api, SOURCE, 300, 2)
        all_jobs.pop()
        source_job = all_jobs.pop(0)
        with self.assertRaisesRegex(Q.AdmissionError, "Missing component execution history"):
            Q.collect(self.api, SOURCE, 300, 2)
        all_jobs.insert(0, source_job)
        for identifier in (9000, 9001):
            original = list(self.f.artifacts)
            self.f.artifacts[:] = [row for row in original if row["id"] != identifier]
            with self.subTest(identifier=identifier), self.assertRaisesRegex(
                    Q.AdmissionError, "Missing/ambiguous exact-attempt artifact"):
                Q.collect(self.api, SOURCE, 300, 2)
            self.f.artifacts[:] = original

    def test_collection_refuses_stale_future_invalid_and_inconsistent_job_attempts(self):
        job = self.retry("desktop-windows")
        for requested in (1, 3):
            with self.subTest(requested=requested), self.assertRaisesRegex(
                    Q.AdmissionError, "Collection must use the current run attempt"):
                Q.collect(self.api, SOURCE, 300, requested)
        for attempt in (0, 3, True, "2"):
            job["run_attempt"] = attempt
            with self.subTest(attempt=attempt), self.assertRaisesRegex(Q.AdmissionError, "future/invalid attempt"):
                Q.collect(self.api, SOURCE, 300, 2)
        job["run_attempt"] = 2
        job["run_id"] = 999
        with self.assertRaisesRegex(Q.AdmissionError, "another run"):
            Q.collect(self.api, SOURCE, 300, 2)
        job["run_id"] = 300
        self.api.collections["/actions/runs/300/jobs?filter=all"][-1] = {**job, "id": job["id"] + 1}
        with self.assertRaisesRegex(Q.AdmissionError, "history differs from its original job"):
            Q.collect(self.api, SOURCE, 300, 2)

    def test_partial_retry_preserves_exact_pr_synthetic_merge_not_service_head(self):
        head, base = "a" * 40, "b" * 40
        self.f.run.update(event="pull_request", head_sha=head, head_branch="topic",
            repository={"full_name": Q.REPOSITORY, "id": 42}, head_repository={"full_name": Q.REPOSITORY, "id": 42},
            pull_requests=[{"number": 2, "head": {"sha": head, "repo": {"id": 42}},
                            "base": {"sha": base, "ref": "main", "repo": {"id": 42}}}])
        self.api.data["/git/commits/" + SOURCE]["parents"] = [{"sha": base}, {"sha": head}]
        self.api.data["/git/commits/" + head] = {"sha": head, "tree": {"sha": TREE}, "parents": [{"sha": base}]}
        for job in self.f.jobs:
            job["head_sha"] = head
        self.retry("desktop-windows")
        for artifact in self.f.artifacts:
            artifact["workflow_run"].update(head_sha=head, head_branch="topic")
        selection = Q.collect(self.api, SOURCE, 300, 2)
        result = Q.aggregate(self.api, selection)
        self.assertEqual(SOURCE, result["source"]["commit"])
        self.assertTrue(all(row["producer"]["serviceHead"] == head for row in result["applications"]))
        with self.assertRaises(Q.AdmissionError):
            Q.collect(self.api, head, 300, 2)
        with self.assertRaises(Q.AdmissionError):
            Q.aggregate(self.api, selection, require_main=True)

    def test_cli_prints_only_source_owned_admission_reason_not_arbitrary_exception(self):
        argv = ["ci_qualification.py", "aggregate", "--source", SOURCE, "--output", "unused.json"]
        public = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "other/repo"}), \
                contextlib.redirect_stdout(public):
            self.assertEqual(Q.main(), 1)
        self.assertEqual(public.getvalue(), "HOLD: Aggregator source/repository differs\n")
        public = io.StringIO()
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(Q.importlib.util, "spec_from_file_location", side_effect=ValueError("PRIVATE_URL_TOKEN")), \
                contextlib.redirect_stdout(public):
            self.assertEqual(Q.main(), 1)
        self.assertEqual(public.getvalue(), "HOLD: component qualification refused\n")


if __name__ == "__main__":
    unittest.main(failfast=True)
