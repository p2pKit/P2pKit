#!/usr/bin/env python3
"""Pure policy/state-machine fixtures; NO real GitHub, build or app evidence."""

import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.parse
import zipfile


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("releases", ROOT / "scripts/publish-sample-release.py")
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)
QUAL_FIXTURE_SPEC = importlib.util.spec_from_file_location("qualification_fixture", Path(__file__).with_name("ci-qualification-test.py"))
QUAL_FIXTURE = importlib.util.module_from_spec(QUAL_FIXTURE_SPEC)
QUAL_FIXTURE_SPEC.loader.exec_module(QUAL_FIXTURE)
FROZEN_SPEC = importlib.util.spec_from_file_location("frozen_set_fixture_policy", ROOT / "scripts/release_application_set.py")
F = importlib.util.module_from_spec(FROZEN_SPEC)
FROZEN_SPEC.loader.exec_module(F)
VERSION = "0.8.0-rc1"
SOURCE, TREE, HEAD = "1" * 40, "2" * 40, "3" * 40
PR_CONTEXTS = {"complete-gate", "review", "scan / osv-scan", "osv-scanner"}
MAIN_CONTEXTS = {"complete-gate", "scan / osv-scan"}
OWNER = {"login": R.OWNER_LOGIN, "id": R.OWNER_ID, "type": "User"}
# Actual GitHub SARIF-check publisher observed on PR466; no publication authority.
OSV_PUBLISHER = {"slug": "github-advanced-security", "id": 57789,
                 "owner": {"login": "github", "id": 9919}}
CREATED, EXPIRES = "2026-09-15T10:15:00Z", "2026-09-29T10:15:00Z"
NOW = R.timestamp("2026-09-20T15:00:00Z")


def hosted_env():
    return {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "GITHUB_REPOSITORY": R.REPO,
            "GITHUB_REF": "refs/heads/main", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_API_URL": R.API,
            "GITHUB_WORKFLOW_REF": R.REPO + "/" + R.WORKFLOW + "@refs/heads/main", "GITHUB_WORKFLOW_SHA": SOURCE,
            "GITHUB_SHA": SOURCE, "GITHUB_RUN_ID": "400", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "publish",
            "GITHUB_EVENT_NAME": "workflow_dispatch"}


def run(identifier, path, sha, event="push"):
    return {"id": identifier, "run_attempt": 1, "path": path, "head_sha": sha, "event": event,
            "repository": {"full_name": R.REPO}, "head_repository": {"full_name": R.REPO},
            "head_branch": "main", "status": "completed", "conclusion": "success", "workflow_id": 77,
            "pull_requests": [{"number": 99, "head": {"sha": HEAD}}]}


class FakeApi:
    """Original Python orchestration with in-memory HTTP and synthetic ZIPs."""
    def __init__(self):
        self.data, self.collections, self.files, self.mutations = {}, {}, {}, []
        self.release, self.ref, self.assets, self.fail_upload_after = None, None, [], None
        self.release_history, self.release_list_queries = [], []
        self.public_probes = []
        self.data["/rules/branches/main"] = [{"type": "pull_request"}, {"type": "required_status_checks",
            "parameters": {"strict_required_status_checks_policy": True,
                           "required_status_checks": [{"context": x} for x in sorted(PR_CONTEXTS)]}}]
        self.data["/commits/" + SOURCE] = {"sha": SOURCE, "commit": {"tree": {"sha": TREE}, "message": "Merge #99 [release ci]"},
                                        "parents": [{"sha": "4" * 40}, {"sha": HEAD}]}
        self.data["/git/ref/heads/main"] = {"object": {"sha": SOURCE}}
        self.data[f"/compare/{SOURCE}...{SOURCE}"] = {"status": "identical", "merge_base_commit": {"sha": SOURCE}}
        pull = {"number": 99, "merged_at": "2026-09-15T10:00:00Z", "merged": True, "merge_commit_sha": SOURCE,
                "base": {"ref": "main", "repo": {"full_name": R.REPO}},
                "head": {"sha": HEAD, "repo": {"full_name": R.REPO}}, "user": OWNER, "merged_by": OWNER, "auto_merge": None}
        self.collections[f"/commits/{SOURCE}/pulls"] = [pull]
        self.data["/pulls/99"] = pull
        self.collections["/pulls/99/reviews"] = [{"id": 1, "state": "APPROVED", "commit_id": HEAD,
            "submitted_at": "2026-09-15T09:00:00Z", "author_association": "MEMBER",
            "user": {"login": "independent-reviewer", "type": "User"}}]
        self.collections["/issues/99/comments"] = [{"id": 55, "user": OWNER, "body": R.APPROVE_PR + HEAD,
            "created_at": "2026-09-15T09:30:00Z", "updated_at": "2026-09-15T09:30:00Z",
            "html_url": f"https://github.com/{R.REPO}/pull/99#issuecomment-55"}]
        for sha, contexts, event in ((HEAD, PR_CONTEXTS, "pull_request"), (SOURCE, MAIN_CONTEXTS, "push")):
            rows = []
            for i, name in enumerate(sorted(contexts), start=100 if sha == HEAD else 200):
                rows.append({"id": i, "name": name, "head_sha": sha, "status": "completed", "conclusion": "success",
                    "completed_at": "2026-09-15T09:00:00Z" if sha == HEAD else "2026-09-15T10:30:00Z",
                    "app": copy.deepcopy(OSV_PUBLISHER) if name == "osv-scanner" else {"slug": "github-actions"},
                    "details_url": f"https://github.com/{R.REPO}/actions/runs/{i}/job/{i}"})
                if name != "osv-scanner":
                    self.data[f"/actions/runs/{i}"] = run(i, R.CHECK_WORKFLOWS[name], sha, event)
            self.collections[f"/commits/{sha}/check-runs?filter=all"] = rows
        producer = run(300, R.PRODUCER, SOURCE)
        self.data["/actions/runs/300"] = producer
        self.collections[f"/actions/workflows/desktop-cross-host.yml/runs?event=push&branch=main&head_sha={SOURCE}"] = [producer]
        self.data["/actions/workflows/desktop-cross-host.yml"] = {"id": 77, "path": R.PRODUCER}
        self.collections["/actions/runs/300/attempts/1/jobs"] = [
            {"id": 10 + i, "name": host, "status": "completed", "conclusion": "success", "run_id": 300, "run_attempt": 1}
            for i, host in enumerate(("ubuntu-latest", "windows-latest", "macos-15"))]
        self.collections["/actions/runs/300/artifacts"] = []
        self.data["/actions/runs/400"] = {**run(400, R.WORKFLOW, SOURCE, "workflow_dispatch"), "status": "in_progress"}
        self.data["/actions/workflows/sample-development-releases.yml"] = {"id": 77, "path": R.WORKFLOW}
        self.data["/environments/" + R.ENVIRONMENT] = {"id": 600, "name": R.ENVIRONMENT, "can_admins_bypass": False,
            "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
            "protection_rules": [{"type": "branch_policy"}, {"type": "required_reviewers", "prevent_self_review": False,
                                  "reviewers": [{"type": "User", "reviewer": OWNER}]}]}
        self.collections["/environments/" + R.ENVIRONMENT + "/deployment-branch-policies"] = [{"name": "main", "type": "branch"}]
        self.data["/actions/runs/400/approvals"] = []
        self.add_evidence(200, "full", [("macOS", "ARM64")])

    def add_evidence(self, identifier, profile, hosts):
        path = f"/actions/runs/{identifier}/artifacts"
        rows = self.collections.setdefault(path, [])
        for i, (runner, arch) in enumerate(hosts):
            rows.append({"id": identifier * 10 + i, "name": f"ordinary-{profile}-evidence-{runner}-{arch}-{SOURCE}-{identifier}-1",
                "expired": False, "created_at": CREATED, "expires_at": EXPIRES,
                "digest": "sha256:" + "a" * 64, "size_in_bytes": 32,
                "workflow_run": {"id": identifier, "head_sha": SOURCE, "head_branch": "main"}})

    def json(self, path, *, method="GET", value=None, missing=False, upload=None):
        if upload is not None:
            if self.fail_upload_after is not None and len(self.assets) == self.fail_upload_after:
                raise R.Hold("Synthetic upload failure")
            self.mutations.append(("UPLOAD", path))
            self.assets.append({"id": len(self.assets) + 1, "name": upload.name, "state": "uploaded",
                "size": upload.stat().st_size, "digest": "sha256:" + hashlib.sha256(upload.read_bytes()).hexdigest()})
            return copy.deepcopy(self.assets[-1])
        if method == "POST":
            assert path == "/releases"
            self.mutations.append((method, path))
            self.release = {**value, "id": 500, "html_url": "https://github.com/" + R.REPO + "/releases/tag/" + value["tag_name"]}
            return copy.deepcopy(self.release)
        if method == "PATCH":
            assert path == "/releases/500"
            self.mutations.append((method, path))
            self.release.update(value)
            self.ref = {"object": {"type": "commit", "sha": SOURCE, "url": R.API + R.PREFIX + "/git/commits/" + SOURCE}}
            return copy.deepcopy(self.release)
        if path.startswith("/releases/tags/"):
            # This endpoint promises published releases, not draft discovery.
            return copy.deepcopy(self.release) if self.release and not self.release["draft"] else None
        if path.startswith("/releases?"):
            self.release_list_queries.append(path)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            assert query["per_page"] == ["100"]
            start = (int(query["page"][0]) - 1) * 100
            rows = self.release_history + ([self.release] if self.release is not None else [])
            return copy.deepcopy(rows[start:start + 100])
        if path == "/releases/500":
            return copy.deepcopy(self.release)
        if path.startswith("/git/ref/tags/"):
            if path in self.data:
                return copy.deepcopy(self.data[path])
            return copy.deepcopy(self.ref)
        if path.startswith("/actions/artifacts/"):
            identifier = int(path.rsplit("/", 1)[1])
            if identifier in tuple(range(1, 5)) + tuple(range(5000, 5012)) + (8001,):
                found = [item for item in self.collections["/actions/runs/300/artifacts"] if item["id"] == identifier]
                if len(found) != 1:
                    raise R.Hold("Synthetic original artifact missing/ambiguous")
                return copy.deepcopy(found[0])
        if path.startswith("/actions/runs/900/attempts/") and path not in self.data:
            return copy.deepcopy(self.data["/actions/runs/900"])
        return copy.deepcopy(self.data[path])

    def pages(self, path, key=None):
        if path == "/releases":
            return R.Api.pages(self, path, key)
        if path == "/releases/500/assets":
            return copy.deepcopy(self.assets)
        return copy.deepcopy(self.collections[path])

    def download(self, artifact, destination):
        destination.write_bytes(self.files[artifact["id"]])

    def public_probe(self, tag, asset):
        self.public_probes.append((tag, asset["file"]))


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sample-release-synthetic-")
        self.base = Path(self.temp.name).resolve()
        self.api = FakeApi()
        self.clock = mock.patch.object(R.time, "time", return_value=NOW)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.environment = mock.patch.dict(os.environ, hosted_env(), clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        os.environ["RUNNER_TEMP"] = str(self.base)
        self.review_count = 0
        self.maven_fixture()
        for i, (platform, runner, arch) in enumerate((("android", "Linux", "x64"), ("linux", "Linux", "x64"),
                                                     ("windows", "Windows", "x64"), ("macos", "macOS", "arm64"))):
            prefix = "sample-android" if platform == "android" else "sample-desktop-" + runner + "-" + arch.upper()
            # RUNNER_ARCH uses X64, not X64 inferred from a runner label.
            artifact = {"id": i + 1, "name": prefix + f"-{SOURCE}-300-1", "expired": False,
                        "created_at": CREATED, "expires_at": EXPIRES,
                        "workflow_run": {"id": 300, "head_sha": SOURCE, "head_branch": "main"}}
            raw = self.bundle(platform, arch)
            artifact.update(size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest())
            self.api.files[i + 1] = raw
            self.api.collections["/actions/runs/300/artifacts"].append(artifact)
        self.api.add_evidence(300, "desktop", [("Linux", "X64"), ("Windows", "X64"), ("macOS", "ARM64")])
        # Genuine validators over synthetic metadata/ciphertext; no qualification predicate is mocked.
        bundles = {i: self.api.files[i] for i in range(1, 5)}
        self.modular = QUAL_FIXTURE.Fixture(self.api)
        for i, (_, (_, _, prefix)) in enumerate(R.QUAL.APPLICATIONS.items(), 1):
            self.modular.artifact(i, prefix + "-300-1", bundles[i])
        self.modular.artifacts.sort(key=lambda item: item["id"])
        self.modular.qualify()

    def tearDown(self):
        self.temp.cleanup()  # Source-defined synthetic bytes only.

    def bundle(self, platform, arch, extra=None, context_change=None):
        payload = {"sample-debug.apk": b"synthetic APK, not executable"} if platform == "android" else {
            f"{kind}-{platform}-{arch}-{SOURCE[:12]}" + (".zip" if platform == "windows" else ".tar.gz"):
            b"synthetic archive, not an application" for kind in ("desktop-ui", "desktop-cli")}
        if platform != "android":
            payload[f"desktop-installer-{platform}-{arch}-{SOURCE[:12]}.{R.PACK.INSTALLER_FORMATS[platform]}"] = b"synthetic installer, not executable"
        artifacts = [{"file": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in payload.items()]
        context = {"repository": R.REPO, "commit": SOURCE, "tree": TREE, "event_name": "push", "ref": "refs/heads/main",
            "run_id": "300", "run_attempt": "1", "job": "run", "workflow_ref": R.REPO + "/" + R.QUAL.WORKFLOW + "@refs/heads/main",
            "workflow_sha": SOURCE, "platform": "linux" if platform == "android" else platform, "architecture": arch, "canonicalVersion": VERSION}
        context.update(context_change or {})
        binding = R.VERSION.version_fields(VERSION)
        embedded = R.VERSION.embedded_identity(VERSION, SOURCE)
        manifest = {"schema": 3, "sourceAndRun": context, "scope": R.PACK.SCOPE, "versionBinding": binding}
        if platform == "android":
            manifest.update(artifact=artifacts[0], agpMetadata={"applicationId": "dev.p2pkit.sample.android", "variant": "debug",
                "versionCode": binding["androidVersionCode"], "versionName": VERSION},
                apkInspection={"binaryManifest": {"applicationId": "dev.p2pkit.sample.android", "versionCode": binding["androidVersionCode"],
                "versionName": VERSION}, "embeddedIdentity": embedded, "signerIdentity": "NOT_VERIFIED"})
        else:
            fields = {"linux": {"Package": "p2pkit-sample", "Version": binding["debianVersion"], "Architecture": "amd64"},
                "windows": {"ProductName": "P2pKit Sample", "ProductVersion": binding["nativeVersion"], "Template": "x64;1033"},
                "macos": {"CFBundleShortVersionString": binding["nativeVersion"], "CFBundleVersion": binding["nativeVersion"]}}[platform]
            artifacts[-1]["nativeMetadata"] = {"fields": fields, "embeddedIdentity": embedded, "reader": "SYNTHETIC_NOT_NATIVE_EVIDENCE"}
            manifest["artifacts"] = artifacts
            manifest["layoutInspection"] = {"embeddedIdentity": embedded}
        payload["manifest.json"] = R.encoded(manifest)
        payload.update({"licenses/" + name: b"synthetic public license" for name in R.PACK.LICENSES})
        if extra:
            payload.update(extra)
        payload["checksums.sha256"] = "".join(hashlib.sha256(raw).hexdigest() + "  " + name + "\n" for name, raw in payload.items()).encode()
        path = self.base / "fixture.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, raw in payload.items():
                archive.writestr(name, raw)
        return path.read_bytes()

    def plan(self):
        # Actual argparse/workflow inputs are strings, not test-only integers.
        return R.admit(self.api, SOURCE, "300", "1")

    def maven_fixture(self):
        tag = "v0.8.0-rc1"
        self.api.data["/actions/runs/900"] = {**run(900, R.MAVEN_WORKFLOW, SOURCE),
                                             "head_branch": tag, "workflow_id": 88}
        self.api.data["/actions/workflows/publish-maven-central.yml"] = {"id": 88, "path": R.MAVEN_WORKFLOW}
        self.api.data["/git/ref/tags/" + tag] = {"ref": "refs/tags/" + tag, "object": {"type": "commit", "sha": SOURCE}}
        raw = b"VERSION_NAME=0.8.0-rc1\nLATEST_PUBLISHED_VERSION=0.7.0-rc3\n"
        self.api.data[f"/contents/gradle.properties?ref={SOURCE}"] = {"type": "file", "path": "gradle.properties",
            "size": len(raw), "encoding": "base64", "content": base64.encodebytes(raw).decode("ascii")}
        self.api.collections["/actions/runs/900/attempts/1/jobs"] = [
            {"id": 910 + i, "name": name, "run_id": 900, "run_attempt": 1, "head_sha": SOURCE,
             "status": "completed", "conclusion": "success", "started_at": "2026-09-20T14:59:00Z", "completed_at": "2026-09-20T15:00:00Z"}
            for i, name in enumerate(("freeze-applications", "verify-release", "publish-release"))]
        self.api.data["/environments/maven-central"] = {**copy.deepcopy(self.api.data["/environments/" + R.ENVIRONMENT]),
            "id": 601, "name": "maven-central"}
        self.api.collections["/environments/maven-central/deployment-branch-policies"] = [{"name": "v*", "type": "tag"}]
        self.api.collections["/actions/runs/900/artifacts"] = []
        return {"name": R.MAVEN_NAME, "id": 900, "run_attempt": 1, "head_sha": SOURCE, "head_branch": tag}

    def maven_plan(self):
        return R.admit(self.api, SOURCE, "300", "1", {"id": 900, "attempt": 1})

    def prepared(self, plan):
        """Construct original in-memory tag-run evidence; never hosted evidence.

        The actual frozen reader, live metadata checks and both approval checks
        execute against FakeApi. No publication gate is mocked to success.
        """
        if "frozenApplicationSet" in plan:
            return plan
        publication = R.maven_publication(self.api, SOURCE, 900, 1)
        qualification = {k: v for k, v in plan.items() if k != "mavenPublication"}
        with tempfile.TemporaryDirectory(dir=self.base) as temporary:
            packages = F.inspect_originals(self.api, qualification, Path(temporary))
        document = {"schema": 1, "scope": F.SCOPE, "maven": F.invocation_fields(publication),
            "qualification": qualification, "environment": F.protected_environment(self.api),
            "preparedAt": int(NOW) - 1, "expiresAt": F.expiry(qualification), "packages": packages}
        raw, stream = R.encoded(document), io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(zipfile.ZipInfo(F.FILE), raw)
        binary = stream.getvalue()
        artifact = {"id": 9001, "name": F.set_name(publication), "expired": False,
            "created_at": "2026-09-20T15:00:00Z", "expires_at": "2026-10-04T15:00:00Z",
            "size_in_bytes": len(binary), "digest": "sha256:" + hashlib.sha256(binary).hexdigest(),
            "workflow_run": {"id": 900, "head_sha": SOURCE, "head_branch": publication["tag"]}}
        self.api.data["/actions/artifacts/9001"] = artifact
        self.api.files[9001] = binary
        self.api.collections["/actions/runs/900/artifacts"] = [artifact]
        self.api.data["/actions/runs/900/approvals"] = [{"state": "approved", "user": OWNER,
            "comment": F.approval_line(document), "environments": [{"id": 601, "name": "maven-central"}]}]
        plan.update(R.frozen_publication_plan(self.api, publication))
        return plan

    def output(self, label="output"):
        path = self.base / label
        path.mkdir()
        return path

    def authorization(self, plan):
        self.review_count += 1
        os.environ["GITHUB_RUN_ATTEMPT"] = str(self.review_count)
        self.api.data["/actions/runs/400"]["run_attempt"] = self.review_count
        directory = self.output("review-" + str(self.review_count))
        self.publish(self.api, plan, directory, False)
        manifest_hash = hashlib.sha256((directory / "sample-release.json").read_bytes()).hexdigest()
        request = R.make_review_request(self.api, plan, R.hosted_context(os.environ), manifest_hash)
        raw = R.encoded(request)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("review-request.json", raw)
            archive.writestr("receipt.json", b'{"scope":"SYNTHETIC_NOT_EXECUTION"}')
            for name in ("sample-release.json", "SHA256SUMS"):
                archive.writestr(name, (directory / name).read_bytes())
        identifier = 4000 + self.review_count
        data = stream.getvalue()
        artifact = {"id": identifier, "name": f"sample-release-review-400-{self.review_count}",
            "expired": False, "created_at": "2026-09-20T15:00:00Z", "expires_at": "2026-10-04T15:00:00Z",
            "size_in_bytes": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "workflow_run": {"id": 400, "head_sha": SOURCE, "head_branch": "main"}}
        self.api.data[f"/actions/artifacts/{identifier}"] = artifact
        self.api.files[identifier] = data
        self.api.data["/actions/runs/400/approvals"] = [{"state": "approved", "comment": R.approval_line(request),
            "user": OWNER, "environments": [{"id": 600, "name": R.ENVIRONMENT}]}]
        return (str(identifier), hashlib.sha256(raw).hexdigest())

    def publish(self, api, plan, directory, mutate):
        self.prepared(plan)
        return R.publish(api, plan, directory, mutate, self.authorization(plan) if mutate else None)

    def test_complete_metadata_admits_exact_four_outputs_without_mutation(self):
        plan = self.plan()
        self.assertEqual(4, len(plan["artifacts"]))
        self.assertEqual("samples-v" + VERSION, plan["tag"])
        self.assertEqual([], self.api.mutations)

    def test_pr_only_results_are_not_required_again_on_main(self):
        plan = self.plan()
        self.assertEqual(PR_CONTEXTS, {x["name"] for x in plan["pullRequest"]["checks"]})
        self.assertEqual(MAIN_CONTEXTS, {x["name"] for x in plan["mainChecks"]})
        self.assertEqual([], self.api.mutations)

    def test_each_pr_check_still_blocks_when_missing_failed_or_wrong_source(self):
        path = f"/commits/{HEAD}/check-runs?filter=all"
        original = copy.deepcopy(self.api.collections[path])
        for name in sorted(PR_CONTEXTS):
            for change in (None, {"conclusion": "failure"}, {"head_sha": SOURCE}):
                self.api.collections[path] = copy.deepcopy(original)
                if change is None:
                    self.api.collections[path] = [x for x in self.api.collections[path] if x["name"] != name]
                else:
                    next(x for x in self.api.collections[path] if x["name"] == name).update(change)
                with self.subTest(name=name, change=change), self.assertRaises(R.Hold):
                    self.plan()
        self.assertEqual([], self.api.mutations)

    def test_actual_github_security_check_projection_admits_without_publication(self):
        # Minimal exact public projection of check116913888164. This is only
        # checks() admission, not a fabricated owner approval or live publication.
        source = "b94d0708235c0df7f20a3bd1c9db3c316fc64ad1"
        path = f"/commits/{source}/check-runs?filter=all"
        row = {"id": 116913888164, "name": "osv-scanner", "head_sha": source,
               "status": "completed", "conclusion": "success", "completed_at": "2026-10-16T09:48:33Z",
               "app": {"slug": "github-advanced-security", "id": 57789,
                       "owner": {"login": "github", "id": 9919}},
               "details_url": "https://github.com/p2pKit/P2pKit/runs/116913888164"}
        self.api.collections[path] = [row]
        result = R.checks(self.api, source, {"osv-scanner"}, "pull_request", 466)
        self.assertEqual(result, [{"id": row["id"], "name": "osv-scanner", "sha": source,
                                  "app": "github-advanced-security", "completedAt": row["completed_at"],
                                  "url": row["details_url"]}])
        self.assertEqual(self.api.mutations, [])

    def test_security_check_requires_exact_typed_app_and_owner_identity(self):
        path = f"/commits/{HEAD}/check-runs?filter=all"
        row = next(x for x in self.api.collections[path] if x["name"] == "osv-scanner")
        bad_apps = [None, [], "github-advanced-security", {},
                    {**OSV_PUBLISHER, "owner": None}, {**OSV_PUBLISHER, "owner": []}]
        for field, values in (("slug", (None, "github-code-scanning", "github-actions", "other")),
                              ("id", (None, "57789", True, 57789.0, 57790))):
            bad_apps.extend({**copy.deepcopy(OSV_PUBLISHER), field: value} for value in values)
        for field, values in (("login", (None, "GitHub", "other")),
                              ("id", (None, "9919", True, 9919.0, 9920))):
            bad_apps.extend({**copy.deepcopy(OSV_PUBLISHER),
                             "owner": {**OSV_PUBLISHER["owner"], field: value}} for value in values)
        for field in ("slug", "id", "owner"):
            app = copy.deepcopy(OSV_PUBLISHER); del app[field]; bad_apps.append(app)
        for field in ("login", "id"):
            app = copy.deepcopy(OSV_PUBLISHER); del app["owner"][field]; bad_apps.append(app)
        for app in bad_apps:
            row["app"] = app
            with self.subTest(app=app), self.assertRaises(R.Hold):
                R.checks(self.api, HEAD, PR_CONTEXTS, "pull_request", 99)
        del row["app"]
        with self.assertRaises(R.Hold):
            R.checks(self.api, HEAD, PR_CONTEXTS, "pull_request", 99)
        row["app"] = copy.deepcopy(OSV_PUBLISHER)
        self.assertEqual(len(R.checks(self.api, HEAD, PR_CONTEXTS, "pull_request", 99)), 4)
        self.assertEqual(self.api.mutations, [])

    def test_genuine_security_publisher_does_not_hide_latest_failed_or_wrong_source_check(self):
        path = f"/commits/{HEAD}/check-runs?filter=all"
        original = next(x for x in self.api.collections[path] if x["name"] == "osv-scanner")
        for change in ({"status": "in_progress", "conclusion": None}, {"conclusion": "failure"},
                       {"conclusion": "skipped"}, {"head_sha": SOURCE},
                       {"app": {**copy.deepcopy(OSV_PUBLISHER), "id": 57790}}):
            latest = {**copy.deepcopy(original), "id": original["id"] + 1000, **change}
            self.api.collections[path].append(latest)
            with self.subTest(change=change), self.assertRaises(R.Hold):
                R.checks(self.api, HEAD, PR_CONTEXTS, "pull_request", 99)
            self.api.collections[path].pop()
        self.assertEqual(self.api.mutations, [])

    def test_each_main_workflow_check_is_required_despite_successful_pr_checks(self):
        path = f"/commits/{SOURCE}/check-runs?filter=all"
        original = copy.deepcopy(self.api.collections[path])
        for name in sorted(MAIN_CONTEXTS):
            self.api.collections[path] = [x for x in original if x["name"] != name]
            with self.subTest(name=name), self.assertRaises(R.Hold):
                self.plan()
        self.assertEqual([], self.api.mutations)

    def test_cli_string_producer_identity_is_normalized_once(self):
        plan = self.plan()
        self.assertIs(type(plan["producer"]["id"]), int)
        self.assertEqual(300, plan["producer"]["id"])
        self.assertEqual(plan, R.admit(self.api, SOURCE, 300, 1))
        self.assertEqual(plan, R.admit(self.api, SOURCE))
        for value in ("0300", "300.0", "0", "-300", True):
            with self.subTest(value=value), self.assertRaises(R.Hold):
                R.admit(self.api, SOURCE, value, "1")

    def newer_check(self, name, event, sha=SOURCE, change=None):
        path = f"/commits/{sha}/check-runs?filter=all"
        previous = next(x for x in self.api.collections[path] if x["name"] == name)
        row = {**previous, "id": 900, "details_url": f"https://github.com/{R.REPO}/actions/runs/900/job/900"}
        row.update(change or {})
        self.api.collections[path].append(row)
        self.api.data["/actions/runs/900"] = run(900, R.CHECK_WORKFLOWS[name], sha, event)
        if name == "complete-gate" and sha == SOURCE:
            self.api.add_evidence(900, "full", [("macOS", "ARM64")])

    def test_latest_successful_main_schedule_and_manual_checks_are_reused(self):
        original = copy.deepcopy(self.api.collections)
        for name in ("complete-gate", "scan / osv-scan"):
            for event in ("schedule", "workflow_dispatch"):
                self.api.collections = copy.deepcopy(original)
                self.newer_check(name, event)
                with self.subTest(name=name, event=event):
                    plan = self.plan()
                    self.assertEqual(900, next(x["id"] for x in plan["mainChecks"] if x["name"] == name))
        self.assertEqual([], self.api.mutations)

    def test_newest_main_failure_or_incomplete_check_is_not_hidden_by_old_success(self):
        original = copy.deepcopy(self.api.collections)
        for name in ("complete-gate", "scan / osv-scan"):
            for event in ("push", "schedule", "workflow_dispatch"):
                for change in ({"conclusion": "failure"}, {"conclusion": "skipped"}, {"status": "in_progress"}):
                    self.api.collections = copy.deepcopy(original)
                    self.newer_check(name, event, change=change)
                    with self.subTest(name=name, event=event, change=change), self.assertRaises(R.Hold):
                        self.plan()

    def test_main_scheduled_manual_checks_still_require_exact_main_workflow_source_and_repo(self):
        original = copy.deepcopy(self.api.collections)
        for event in ("schedule", "workflow_dispatch"):
            for change in ({"head_branch": "topic"}, {"head_sha": HEAD},
                           {"head_repository": {"full_name": "fork/P2pKit"}},
                           {"path": R.PRODUCER}, {"event": "pull_request"}):
                self.api.collections = copy.deepcopy(original)
                self.newer_check("complete-gate", event)
                self.api.data["/actions/runs/900"].update(change)
                with self.subTest(event=event, change=change), self.assertRaises(R.Hold):
                    self.plan()

    def test_pr_checks_do_not_admit_main_schedule_or_manual_events(self):
        original = copy.deepcopy(self.api.collections)
        for event in ("schedule", "workflow_dispatch"):
            self.api.collections = copy.deepcopy(original)
            self.newer_check("complete-gate", event, sha=HEAD)
            with self.subTest(event=event), self.assertRaises(R.Hold):
                self.plan()

    def detached_merged_pr_checks(self):
        pull = self.api.data["/pulls/99"]
        pull.update(state="closed", created_at="2026-09-15T08:00:00Z")
        pull["head"]["ref"] = "reviewed-feature"
        for row in self.api.collections[f"/commits/{HEAD}/check-runs?filter=all"]:
            if row["app"]["slug"] == "github-actions":
                self.api.data[f"/actions/runs/{row['id']}"].update(
                    pull_requests=[], head_branch="reviewed-feature", created_at="2026-09-15T08:30:00Z")

    def test_merged_pr_checks_survive_empty_dynamic_associations(self):
        self.detached_merged_pr_checks()
        with mock.patch.object(self.api, "json", wraps=self.api.json) as requests:
            checked = R.checks(self.api, HEAD, PR_CONTEXTS, "pull_request", 99)
        self.assertEqual(4, len(checked))
        self.assertEqual(1, sum(call.args[0] == "/pulls/99" for call in requests.call_args_list))
        self.assertEqual(HEAD, self.plan()["pullRequest"]["head"])
        self.assertEqual([], self.api.mutations)

    def test_empty_pr_association_requires_actual_merged_source_branch_and_timing(self):
        self.detached_merged_pr_checks()
        original = copy.deepcopy(self.api.data)
        pull = original["/pulls/99"]
        changes = [
            ("/pulls/99", {"number": 100}), ("/pulls/99", {"merged": False}),
            ("/pulls/99", {"state": "open"}),
            ("/pulls/99", {"base": {**pull["base"], "ref": "topic"}}),
            ("/pulls/99", {"base": {**pull["base"], "repo": {"full_name": "fork/P2pKit"}}}),
            ("/pulls/99", {"head": {**pull["head"], "repo": {"full_name": "fork/P2pKit"}}}),
            ("/pulls/99", {"head": {**pull["head"], "sha": SOURCE}}),
            ("/pulls/99", {"head": {**pull["head"], "ref": ""}}),
            ("/pulls/99", {"created_at": "2026-09-15T09:01:00Z"}),
            ("/pulls/99", {"merged_at": "2026-09-15T08:59:00Z"}),
        ]
        gate = next(row for row in self.api.collections[f"/commits/{HEAD}/check-runs?filter=all"]
                    if row["name"] == "complete-gate")
        path = f"/actions/runs/{gate['id']}"
        changes.extend((path, change) for change in (
            {"created_at": "2026-09-15T07:59:00Z"}, {"created_at": "2026-09-15T09:01:00Z"},
            {"head_branch": "other-feature"}, {"head_sha": SOURCE}, {"event": "push"},
            {"repository": {"full_name": "fork/P2pKit"}},
            {"head_repository": {"full_name": "fork/P2pKit"}},
        ))
        for path, change in changes:
            self.api.data = copy.deepcopy(original)
            self.api.data[path].update(change)
            with self.subTest(path=path, change=change), self.assertRaises(R.Hold):
                R.checks(self.api, HEAD, PR_CONTEXTS, "pull_request", 99)

    def test_nonempty_or_malformed_pr_association_never_uses_merged_fallback(self):
        self.detached_merged_pr_checks()
        gate = next(row for row in self.api.collections[f"/commits/{HEAD}/check-runs?filter=all"]
                    if row["name"] == "complete-gate")
        run = self.api.data[f"/actions/runs/{gate['id']}"]
        for associations in ([{"number": 100, "head": {"sha": HEAD}}],
                             [{"number": 99, "head": {"sha": SOURCE}}], {}, None, "missing"):
            if associations == "missing":
                run.pop("pull_requests", None)
            else:
                run["pull_requests"] = associations
            with mock.patch.object(self.api, "json", wraps=self.api.json) as requests:
                with self.subTest(associations=associations), self.assertRaises(R.Hold):
                    R.checks(self.api, HEAD, PR_CONTEXTS, "pull_request", 99)
            self.assertFalse(any(call.args[0] == "/pulls/99" for call in requests.call_args_list))

    def test_merged_fallback_never_hides_latest_failed_or_incomplete_check(self):
        self.detached_merged_pr_checks()
        original = copy.deepcopy(self.api.collections)
        for change in ({"conclusion": "failure"}, {"conclusion": "skipped"}, {"status": "in_progress"}):
            self.api.collections = copy.deepcopy(original)
            self.newer_check("complete-gate", "pull_request", sha=HEAD, change=change)
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.plan()

    def test_trigger_event_set_is_explicit_for_each_maintained_workflow(self):
        for name, path in R.TRIGGERS.items():
            event_payload = {"name": name, "id": 900, "head_sha": SOURCE}
            for event in ("push", "schedule", "workflow_dispatch", "pull_request", "pull_request_target"):
                self.api.data["/actions/runs/900"] = run(900, path, SOURCE, event)
                with self.subTest(name=name, event=event), self.assertRaises(R.Hold):
                    R.trigger_source(self.api, event_payload)
        with self.assertRaises(R.Hold):
            R.trigger_source(self.api, {"name": "Untrusted workflow", "id": 900, "head_sha": SOURCE})

    def test_wrong_producer_event_repo_workflow_commit_and_status_reject(self):
        path = "/actions/runs/300"
        original = copy.deepcopy(self.api.data[path])
        for key, value in (("event", "pull_request"), ("head_sha", HEAD), ("head_branch", "topic"),
                           ("path", ".github/workflows/attacker.yml"), ("workflow_id", 1),
                           ("head_repository", {"full_name": "fork/P2pKit"}), ("event", "pull_request_target")):
            self.api.data[path] = {**original, key: value}
            with self.subTest(key=key), self.assertRaises(R.Hold):
                self.plan()
        self.assertEqual([], self.api.mutations)

    def test_missing_failed_skipped_and_forged_required_checks_reject(self):
        path = f"/commits/{SOURCE}/check-runs?filter=all"
        original = copy.deepcopy(self.api.collections[path])
        for key, value in (("conclusion", "failure"), ("conclusion", "skipped"), ("head_sha", HEAD),
                           ("app", {"slug": "unknown"}), ("details_url", "https://attacker.invalid")):
            self.api.collections[path] = copy.deepcopy(original)
            self.api.collections[path][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(R.Hold):
                self.plan()
        self.api.collections[path] = []
        with self.assertRaises(R.Hold):
            self.plan()

    def test_changed_required_policy_is_not_silently_waived(self):
        self.api.data["/rules/branches/main"][1]["parameters"]["required_status_checks"].append({"context": "new-required-check"})
        with self.assertRaises(R.Hold):
            self.plan()

    def test_owner_authorizes_own_pr_without_a_second_account_or_native_approved_review(self):
        self.api.collections["/pulls/99/reviews"] = []
        plan = self.plan()
        self.assertEqual(R.OWNER_ID, plan["pullRequest"]["ownerAuthorization"]["ownerId"])
        self.assertNotIn("reviews", plan["pullRequest"])

    def test_outstanding_formal_change_requests_still_reject(self):
        self.api.collections["/pulls/99/reviews"][0]["state"] = "CHANGES_REQUESTED"
        with self.assertRaisesRegex(R.Hold, "Unresolved formal change request"):
            self.plan()

    def test_unmerged_or_non_preserving_candidate_rejects(self):
        self.api.data["/pulls/99"]["merged"] = False
        with self.assertRaises(R.Hold):
            self.plan()
        self.api.data["/pulls/99"]["merged"] = True
        self.api.data["/commits/" + SOURCE]["parents"] = [{"sha": HEAD}]
        with self.assertRaises(R.Hold):
            self.plan()

    def test_missing_host_and_mixed_attempt_cannot_publish_partial_platform_set(self):
        self.api.collections["/actions/runs/300/attempts/1/jobs"][0]["run_attempt"] = 2
        with self.assertRaises(R.Hold):
            self.plan()
        self.api.collections["/actions/runs/300/attempts/1/jobs"].pop()
        with self.assertRaises(R.Hold):
            self.plan()

    def test_expired_missing_digest_duplicate_and_wrong_artifact_source_reject(self):
        path = "/actions/runs/300/artifacts"
        original = copy.deepcopy(self.api.collections[path])
        for change in ({"expired": True}, {"digest": ""}, {"size_in_bytes": R.ARCHIVE_LIMIT + 1},
                       {"workflow_run": {"id": 300, "head_sha": HEAD, "head_branch": "main"}}):
            self.api.collections[path] = copy.deepcopy(original)
            self.api.collections[path][0].update(change)
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.plan()
        self.api.collections[path] = original + [original[0]]
        with self.assertRaises(R.Hold):
            self.plan()

    def test_verify_inspects_all_original_bundles_and_never_mutates(self):
        result = self.publish(self.api, self.plan(), self.output(), False)
        self.assertEqual("VERIFIED_NOT_PUBLISHED", result["result"])
        self.assertEqual(7, len(result["assets"]))
        self.assertEqual([".apk", ".deb", ".msi", ".dmg"], [Path(x["file"]).suffix for x in result["assets"][:4]])
        self.assertEqual([], self.api.mutations)

    def test_direct_installers_and_notices_preserve_the_original_producer_members(self):
        plan, destination = self.plan(), self.output()
        result = self.publish(self.api, plan, destination, False)
        for asset in result["assets"][:4]:
            with zipfile.ZipFile(io.BytesIO(self.api.files[asset["artifactId"]])) as source:
                self.assertEqual(source.read(asset["member"]), (destination / asset["file"]).read_bytes())
            self.assertEqual(asset["sha256"], hashlib.sha256((destination / asset["file"]).read_bytes()).hexdigest())
        with zipfile.ZipFile(destination / "sample-notices.zip") as notices:
            self.assertEqual(sorted(R.PACK.LICENSES), sorted(notices.namelist()))
            self.assertTrue(all(notices.read(name) == b"synthetic public license" for name in R.PACK.LICENSES))
        manifest = json.loads((destination / "sample-release.json").read_bytes())
        self.assertEqual(result["assets"][:5], manifest["releaseAssets"])

    def test_differing_cross_platform_notices_prevent_publication(self):
        raw = self.bundle("linux", "x64", extra={"licenses/P2pKit-LICENSE": b"different public notice"})
        self.api.files[2] = raw
        self.api.collections["/actions/runs/300/artifacts"][1].update(
            size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest())
        self.modular.qualify()  # New synthetic selection binds the intentionally bad notices.
        with self.assertRaisesRegex(ValueError, "notices differ"):
            self.publish(self.api, self.plan(), self.output(), True)
        self.assertEqual([], self.api.mutations)

    def test_unsafe_path_private_extra_and_wrong_manifest_source_reject(self):
        for i, changes in enumerate(({"extra": {"../escape": b"bad"}}, {"extra": {"private-child.log": b"bad"}},
                                     {"context_change": {"commit": HEAD}}, {"context_change": {"run_attempt": "2"}})):
            raw = self.bundle("android", "x64", **changes)
            artifact = self.plan()["artifacts"][0]
            artifact.update(size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest())
            path = self.base / f"bad-{i}.zip"
            path.write_bytes(raw)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                R.inspect_bundle(path, artifact, self.plan())

    def test_tampered_bundle_prevents_all_mutation(self):
        plan = self.plan()
        self.api.files[1] += b"tampered"
        with self.assertRaises(ValueError):
            self.publish(self.api, plan, self.output(), True)
        self.assertEqual([], self.api.mutations)

    def test_first_publish_is_draft_then_exact_uploads_then_prerelease_readback(self):
        result = self.publish(self.api, self.plan(), self.output(), True)
        self.assertEqual("PUBLISHED_DEVELOPMENT_PRERELEASE", result["result"])
        self.assertEqual(("POST", "/releases"), self.api.mutations[0])
        self.assertEqual(("PATCH", "/releases/500"), self.api.mutations[-1])
        self.assertEqual(7, len(self.api.assets))
        self.assertFalse(self.api.release["draft"])
        self.assertTrue(self.api.release["prerelease"])
        self.assertEqual("false", self.api.release["make_latest"])
        self.assertFalse(self.api.release["tag_name"].startswith("v"))

    def test_published_rerun_checks_same_bytes_and_does_not_mutate(self):
        plan = self.plan()
        self.publish(self.api, plan, self.output(), True)
        self.api.mutations.clear()
        self.publish(self.api, plan, self.output("rerun"), True)
        self.assertEqual([], self.api.mutations)

    def test_partial_draft_resumes_only_missing_assets(self):
        plan = self.plan()
        self.api.fail_upload_after = 2
        with self.assertRaises(R.Hold):
            self.publish(self.api, plan, self.output(), True)
        self.assertTrue(self.api.release["draft"])
        self.assertIsNone(self.api.json("/releases/tags/" + plan["tag"], missing=True))
        self.api.fail_upload_after = None
        self.api.mutations.clear()
        self.publish(self.api, plan, self.output("resume"), True)
        self.assertEqual(5, sum(x[0] == "UPLOAD" for x in self.api.mutations))
        self.assertEqual(0, sum(x[0] == "POST" for x in self.api.mutations))
        self.assertEqual(("PATCH", "/releases/500"), self.api.mutations[-1])

    def test_existing_draft_on_later_release_page_is_resumed_without_second_post(self):
        plan = self.plan()
        self.api.fail_upload_after = 2
        with self.assertRaises(R.Hold):
            self.publish(self.api, plan, self.output(), True)
        self.api.release_history = [{"id": 1000 + i, "tag_name": "unrelated-" + str(i)} for i in range(100)]
        self.api.fail_upload_after = None
        self.api.mutations.clear()
        self.api.release_list_queries.clear()
        self.publish(self.api, plan, self.output("resume"), True)
        self.assertEqual(["/releases?per_page=100&page=1", "/releases?per_page=100&page=2"], self.api.release_list_queries)
        self.assertFalse(any(x[0] == "POST" for x in self.api.mutations))
        self.assertEqual(5, sum(x[0] == "UPLOAD" for x in self.api.mutations))

    def test_ambiguous_same_tag_drafts_prevent_all_mutation(self):
        plan = self.plan()
        self.api.fail_upload_after = 2
        with self.assertRaises(R.Hold):
            self.publish(self.api, plan, self.output(), True)
        self.api.release_history = [{**self.api.release, "id": 501}]
        self.api.fail_upload_after = None
        self.api.mutations.clear()
        with self.assertRaises(R.Hold):
            self.publish(self.api, plan, self.output("ambiguous"), True)
        self.assertEqual([], self.api.mutations)

    def test_changed_draft_body_target_or_scope_is_never_adopted(self):
        plan = self.plan()
        self.api.fail_upload_after = 2
        with self.assertRaises(R.Hold):
            self.publish(self.api, plan, self.output(), True)
        original = copy.deepcopy(self.api.release)
        self.api.fail_upload_after = None
        self.api.mutations.clear()
        for i, change in enumerate(({"body": "changed"}, {"target_commitish": HEAD}, {"prerelease": False}, {"name": "changed"})):
            self.api.release = {**original, **change}
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.publish(self.api, plan, self.output("changed" + str(i)), True)
            self.assertEqual([], self.api.mutations)

    def test_collision_unknown_asset_or_missing_digest_never_overwrites(self):
        plan = self.plan()
        self.publish(self.api, plan, self.output(), True)
        original = copy.deepcopy(self.api.assets)
        for i, change in enumerate(({"digest": None}, {"name": "unexpected.log"}, {"state": "starter"})):
            self.api.assets = copy.deepcopy(original)
            self.api.assets[0].update(change)
            self.api.mutations.clear()
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.publish(self.api, plan, self.output("collision" + str(i)), True)
            self.assertEqual([], self.api.mutations)

    def test_wrong_tag_and_orphan_tag_are_not_adopted(self):
        for i, sha in enumerate((HEAD, SOURCE)):
            self.api.ref = {"object": {"type": "commit", "sha": sha, "url": R.API + R.PREFIX + "/git/commits/" + sha}}
            with self.subTest(sha=sha), self.assertRaises(R.Hold):
                self.publish(self.api, self.plan(), self.output("tag" + str(i)), True)
            self.assertEqual([], self.api.mutations)

    def test_preexisting_workspace_is_not_written(self):
        path = self.output()
        sentinel = path / "important.zip"
        sentinel.write_bytes(b"keep")
        with self.assertRaises(R.Hold):
            self.publish(self.api, self.plan(), path, True)
        self.assertEqual(b"keep", sentinel.read_bytes())

    def test_context_rejects_local_fork_branch_and_wrong_publisher_source(self):
        env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "GITHUB_REPOSITORY": R.REPO,
               "GITHUB_REF": "refs/heads/main", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_API_URL": R.API,
               "GITHUB_WORKFLOW_REF": R.REPO + "/" + R.WORKFLOW + "@refs/heads/main", "GITHUB_WORKFLOW_SHA": SOURCE,
               "GITHUB_SHA": SOURCE, "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "workflow_dispatch"}
        self.assertEqual(SOURCE, R.hosted_context(env)["source"])
        for key, value in (("GITHUB_ACTIONS", "false"), ("GITHUB_REPOSITORY", "fork/P2pKit"),
                           ("GITHUB_REF", "refs/heads/topic"), ("GITHUB_SHA", HEAD), ("GITHUB_EVENT_NAME", "pull_request_target")):
            with self.subTest(key=key), self.assertRaises(R.Hold):
                R.hosted_context({**env, key: value})

    def test_marker_is_case_sensitive_and_only_the_actual_main_commit_counts(self):
        for message in (None, "", "normal merge", "[Release CI]", "[release CI]", "[release  ci]"):
            self.api.data["/commits/" + SOURCE]["commit"]["message"] = message
            self.api.data["/pulls/99"]["body"] = "[release ci]"
            self.api.data["/commits/" + HEAD] = {"commit": {"message": "[release ci]"}}
            with self.subTest(message=message), self.assertRaisesRegex(R.Hold, "case-sensitive"):
                self.plan()
        self.assertEqual([], self.api.mutations)

    def test_owner_comment_identity_head_timing_and_origin_are_mandatory(self):
        original = copy.deepcopy(self.api.collections["/issues/99/comments"][0])
        changes = [{"user": {**OWNER, "id": R.OWNER_ID + 1}}, {"user": {**OWNER, "login": "other"}},
            {"user": {**OWNER, "type": "Bot"}}, {"body": R.APPROVE_PR + SOURCE}, {"body": "APPROVED"},
            {"body": R.APPROVE_PR + HEAD + " extra"}, {"created_at": "2026-09-15T08:59:59Z"},
            {"created_at": "2026-09-15T10:00:01Z"}, {"updated_at": "2026-09-15T10:00:01Z"},
            {"updated_at": "2026-09-15T09:29:59Z"}, {"html_url": "https://attacker.invalid/approval"}]
        for change in changes:
            self.api.collections["/issues/99/comments"] = [{**original, **change}]
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.plan()
        self.api.collections["/issues/99/comments"] = []
        with self.assertRaises(R.Hold):
            self.plan()  # A native review must not silently replace the chosen owner mechanism.
        self.assertEqual([], self.api.mutations)

    def test_later_owner_command_cannot_be_hidden_by_an_old_matching_approval(self):
        self.api.collections["/issues/99/comments"].append({**self.api.collections["/issues/99/comments"][0],
            "id": 56, "body": R.APPROVE_PR + SOURCE})
        with self.assertRaises(R.Hold):
            self.plan()

    def test_premerge_edited_command_is_not_attributed_to_the_original_author(self):
        self.api.collections["/issues/99/comments"][0]["updated_at"] = "2026-09-15T09:45:00Z"
        with self.assertRaisesRegex(R.Hold, "must be unedited"):
            self.plan()
        self.assertEqual([], self.api.mutations)

    def test_other_pr_author_merger_automatic_merge_and_weakened_strict_checks_reject(self):
        pull = copy.deepcopy(self.api.data["/pulls/99"])
        for change in ({"user": {**OWNER, "id": 1}}, {"merged_by": {**OWNER, "id": 1}}, {"auto_merge": {"enabled_by": OWNER}}):
            self.api.data["/pulls/99"] = {**pull, **change}
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.plan()
        self.api.data["/pulls/99"] = pull
        self.api.data["/rules/branches/main"][1]["parameters"]["strict_required_status_checks_policy"] = False
        with self.assertRaises(R.Hold):
            self.plan()

    def test_all_fourteen_exact_component_evidence_uploads_are_required(self):
        self.assertEqual(14, len(R.QUAL.COMPONENTS))
        self.assertEqual(list(R.QUAL.COMPONENTS), [x["component"] for x in self.plan()["evidence"]])
        original = copy.deepcopy(self.api.collections)
        for change in ("missing", "expired", "other_attempt", "wrong_source", "duplicate"):
            self.api.collections = copy.deepcopy(original)
            rows = self.api.collections["/actions/runs/300/artifacts"]
            item = next(x for x in rows if x["name"].startswith("ci-evidence-"))
            if change == "missing": rows.remove(item)
            elif change == "expired": item["expired"] = True
            elif change == "other_attempt": item["name"] = item["name"][:-1] + "2"
            elif change == "wrong_source": item["workflow_run"]["head_sha"] = HEAD
            else: rows.append(copy.deepcopy(item))
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.plan()
        self.assertEqual([], self.api.mutations)

    def test_retention_and_wall_expiry_are_checked_even_if_expired_flag_is_false(self):
        item = self.api.collections["/actions/runs/300/artifacts"][0]
        original = copy.deepcopy(item)
        for change in ({"expires_at": "2026-09-20T15:00:00Z"}, {"expires_at": "2026-10-30T00:00:00Z"},
                       {"created_at": "2026-09-21T00:00:00Z"}, {"expires_at": ""}, {"expires_at": "2026-09-99T00:00:00Z"}):
            item.clear()
            item.update({**original, **change})
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.plan()

    def test_missing_or_changed_environment_protections_reject_read_only(self):
        key = "/environments/" + R.ENVIRONMENT
        original = copy.deepcopy(self.api.data[key])
        changes = [{"can_admins_bypass": True}, {"name": "maven-central"}, {"protection_rules": []},
            {"deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False}}]
        for change in changes:
            self.api.data[key] = {**original, **change}
            with self.subTest(change=change), self.assertRaises(R.Hold):
                R.publication_environment(self.api)
        self.api.data[key] = copy.deepcopy(original)
        self.api.data[key]["protection_rules"][1]["reviewers"][0]["reviewer"] = {**OWNER, "id": 1}
        with self.assertRaises(R.Hold): R.publication_environment(self.api)
        self.api.data[key] = copy.deepcopy(original)
        self.api.data[key]["protection_rules"][1]["prevent_self_review"] = True
        with self.assertRaises(R.Hold): R.publication_environment(self.api)
        self.api.data[key] = copy.deepcopy(original)
        self.api.collections[key + "/deployment-branch-policies"] = [{"name": "main", "type": "tag"}]
        with self.assertRaises(R.Hold): R.publication_environment(self.api)
        self.assertEqual([], self.api.mutations)

    def test_postbuild_approval_is_required_for_every_mutating_call(self):
        plan = self.prepared(self.plan())
        descriptor = self.authorization(plan)
        original = copy.deepcopy(self.api.data["/actions/runs/400/approvals"][0])
        changes = [{"state": "rejected"}, {"user": {**OWNER, "id": 1}}, {"comment": ""}, {"comment": "approved"},
            {"comment": original["comment"].replace("400/1", "400/2")},
            {"comment": original["comment"][:-1] + ("a" if original["comment"][-1] != "a" else "b")},
            {"environments": [{"id": 601, "name": R.ENVIRONMENT}]}, {"environments": [{"id": 600, "name": "maven-central"}]}]
        for i, change in enumerate(changes):
            self.api.data["/actions/runs/400/approvals"] = [{**original, **change}]
            with self.subTest(change=change), self.assertRaises(R.Hold):
                R.publish(self.api, plan, self.output("denied-" + str(i)), True, descriptor)
            self.assertEqual([], self.api.mutations)
        for i, rows in enumerate(([], [original, original], [original, {**original, "state": "rejected"}])):
            self.api.data["/actions/runs/400/approvals"] = rows
            with self.assertRaises(R.Hold): R.publish(self.api, plan, self.output("missing-" + str(i)), True, descriptor)
        with self.assertRaises(R.Hold): R.publish(self.api, plan, self.output("no-descriptor"), True)
        self.assertEqual([], self.api.mutations)

    def test_rerun_cannot_reuse_an_old_environment_approval_or_request(self):
        plan = self.plan()
        descriptor = self.authorization(plan)
        os.environ["GITHUB_RUN_ATTEMPT"] = "2"
        self.api.data["/actions/runs/400"]["run_attempt"] = 2
        with self.assertRaises(R.Hold): R.publish(self.api, plan, self.output(), True, descriptor)
        self.api.data[f"/actions/artifacts/{descriptor[0]}"]["name"] = "sample-release-review-400-2"
        with self.assertRaises(R.Hold): R.publish(self.api, plan, self.output("renamed"), True, descriptor)
        self.assertEqual([], self.api.mutations)

    def test_changed_environment_artifact_evidence_and_checks_after_review_prevent_mutation(self):
        plan = self.plan()
        descriptor = self.authorization(plan)
        original_data, original_collections = copy.deepcopy(self.api.data), copy.deepcopy(self.api.collections)
        changes = [lambda: self.api.data["/environments/" + R.ENVIRONMENT].update(id=601),
            lambda: self.api.data[f"/actions/artifacts/{descriptor[0]}"].update(expired=True),
            lambda: next(x for x in self.api.collections["/actions/runs/300/artifacts"] if x["id"] == 5000).update(digest="sha256:" + "b" * 64),
            lambda: self.api.collections[f"/commits/{SOURCE}/check-runs?filter=all"][0].update(conclusion="failure")]
        for i, change in enumerate(changes):
            self.api.data, self.api.collections = copy.deepcopy(original_data), copy.deepcopy(original_collections)
            change()
            with self.subTest(change=i), self.assertRaises(R.Hold):
                R.publish(self.api, plan, self.output("changed-review-" + str(i)), True, descriptor)
            self.assertEqual([], self.api.mutations)

    def test_revoked_approval_after_app_download_is_rechecked_before_draft_creation(self):
        plan = self.plan()
        descriptor = self.authorization(plan)
        download = self.api.download
        def revoked(artifact, destination):
            download(artifact, destination)
            if artifact["id"] == 4:
                self.api.data["/actions/runs/400/approvals"] = []
        self.api.download = revoked
        with self.assertRaises(R.Hold): R.publish(self.api, plan, self.output(), True, descriptor)
        self.assertEqual([], self.api.mutations)

    def test_publication_context_cannot_be_replaced_by_another_job_or_local_cli(self):
        plan = self.plan()
        descriptor = self.authorization(plan)
        for i, change in enumerate(({"GITHUB_JOB": "verify-only"}, {"GITHUB_ACTIONS": "false"}, {"GITHUB_RUN_ID": "401"})):
            with mock.patch.dict(os.environ, change), self.subTest(change=change), self.assertRaises((R.Hold, KeyError)):
                R.publish(self.api, plan, self.output("caller-" + str(i)), True, descriptor)
        self.assertEqual([], self.api.mutations)

    def test_public_apps_exclude_review_and_private_evidence_and_all_get_anonymous_probes(self):
        result = self.publish(self.api, self.plan(), self.output(), True)
        names = {x["name"] for x in self.api.assets}
        self.assertEqual({x[1] for x in self.api.public_probes}, names)
        self.assertEqual(7, len(names))
        self.assertFalse(any("evidence" in x or "review" in x or x.endswith(".gpg") for x in names))
        self.assertTrue(result["publicFullDownloadHashesVerified"])

    def test_anonymous_probe_uses_no_credentials_even_on_redirect(self):
        calls = []
        class Response(io.BytesIO):
            status = 200
            headers = {"Content-Length": "17"}
        class Opener:
            def open(self, request, timeout):
                calls.append(request)
                self_outer.assertEqual(30, timeout)
                if len(calls) == 1:
                    raise R.urllib.error.HTTPError(request.full_url, 302, "synthetic redirect",
                        {"Location": "https://release-assets.githubusercontent.com/synthetic"}, io.BytesIO())
                return Response(b"synthetic payload")
        self_outer = self
        api = R.Api("synthetic-fixture-token-not-a-credential")
        api.opener = Opener()
        api.public_probe("samples-" + SOURCE, {"file": "example.apk", "bytes": 17, "sha256": hashlib.sha256(b"synthetic payload").hexdigest()})
        self.assertEqual(2, len(calls))
        self.assertTrue(all(x.get_header("Authorization") is None and x.get_header("Range") is None for x in calls))

    def test_anonymous_full_download_rejects_a_wrong_last_byte_or_partial_body(self):
        class Response(io.BytesIO):
            status = 200
            headers = {"Content-Length": "17"}
        asset = {"file": "example.apk", "bytes": 17, "sha256": hashlib.sha256(b"synthetic payload").hexdigest()}
        api = R.Api("synthetic-fixture-token-not-a-credential")
        api.opener = mock.Mock()
        for raw in (b"s", b"synthetic payloaX", b"synthetic payloadX"):
            api.opener.open.return_value = Response(raw)
            with self.subTest(raw=raw), self.assertRaises(R.Hold):
                api.public_probe("samples-v" + VERSION, asset)
        partial = Response(b"synthetic payload")
        partial.status = 206
        partial.headers = {"Content-Range": "bytes 0-16/17"}
        api.opener.open.return_value = partial
        with self.assertRaises(R.Hold):
            api.public_probe("samples-v" + VERSION, asset)

    def test_schema_two_preview_is_not_qualified_for_versioned_delivery(self):
        plan = self.plan()
        artifact = plan["artifacts"][0]
        with zipfile.ZipFile(io.BytesIO(self.api.files[artifact["id"]])) as archive:
            manifest = json.loads(archive.read("manifest.json"))
        manifest["schema"] = 2
        raw = self.bundle("android", "x64", extra={"manifest.json": R.encoded(manifest)})
        path = self.base / "historical-preview.zip"
        path.write_bytes(raw)
        artifact.update(size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest())
        with self.assertRaises(R.Hold):
            R.inspect_bundle(path, artifact, plan)

    def test_maven_completion_binds_version_and_reuses_exact_qualified_main_apps(self):
        event = self.maven_fixture()
        self.assertEqual(SOURCE, R.trigger_source(self.api, event))
        plan, ordinary = self.maven_plan(), self.plan()
        self.assertEqual("samples-v0.8.0-rc1", plan["tag"])
        for key in ("source", "producer", "pullRequest", "mainChecks", "artifacts", "scope", "evidence"):
            self.assertEqual(ordinary[key], plan[key])
        self.assertEqual({"freeze-applications", "verify-release", "publish-release"}, {x["name"] for x in plan["mavenPublication"]["jobs"]})
        self.assertEqual(SOURCE, plan["mavenPublication"]["source"])
        self.assertEqual([], self.api.mutations)

    def test_maven_failed_wrong_or_newer_attempt_never_triggers_sample_publication(self):
        event = self.maven_fixture()
        path = "/actions/runs/900"
        original = copy.deepcopy(self.api.data[path])
        changes = [{"id": 901}, {"run_attempt": 2}, {"path": R.PRODUCER}, {"workflow_id": 77},
            {"head_sha": HEAD}, {"event": "workflow_dispatch"}, {"event": "pull_request"},
            {"repository": {"full_name": "other/P2pKit"}}, {"head_repository": {"full_name": "fork/P2pKit"}},
            {"status": "in_progress"}, {"conclusion": "failure"}, {"conclusion": "skipped"}]
        for change in changes:
            self.api.data[path] = {**original, **change}
            with self.subTest(change=change), self.assertRaises(R.Hold):
                R.trigger_source(self.api, event)
        self.api.data[path] = original
        with self.assertRaises(R.Hold):
            R.trigger_source(self.api, {**event, "head_branch": "v0.8.0"})
        with self.assertRaises(R.Hold):
            R.trigger_source(self.api, {**event, "run_attempt": 2})
        self.assertEqual([], self.api.mutations)

    def test_maven_both_jobs_must_pass_in_the_bound_source_and_attempt(self):
        self.maven_fixture()
        path = "/actions/runs/900/attempts/1/jobs"
        original = copy.deepcopy(self.api.collections[path])
        for index in (0, 1, 2):
            for change in ({"conclusion": "failure"}, {"conclusion": "skipped"}, {"status": "queued"},
                           {"run_attempt": 2}, {"run_id": 901}, {"head_sha": HEAD}, {"completed_at": ""}):
                self.api.collections[path] = copy.deepcopy(original)
                self.api.collections[path][index].update(change)
                with self.subTest(index=index, change=change), self.assertRaises(R.Hold):
                    self.maven_plan()
            for rows in (original[:index] + original[index + 1:], original + [original[index]]):
                self.api.collections[path] = copy.deepcopy(rows)
                with self.subTest(index=index, rows=len(rows)), self.assertRaises(R.Hold):
                    self.maven_plan()

    def test_maven_annotated_tag_is_resolved_without_moving_it(self):
        self.maven_fixture()
        tag_sha = "a" * 40
        self.api.data["/git/ref/tags/v0.8.0-rc1"]["object"] = {"type": "tag", "sha": tag_sha}
        self.api.data["/git/tags/" + tag_sha] = {"sha": tag_sha, "object": {"type": "commit", "sha": SOURCE}}
        self.assertEqual("v0.8.0-rc1", self.maven_plan()["mavenPublication"]["tag"])
        self.assertEqual([], self.api.mutations)

    def test_maven_wrong_tag_target_reference_and_tag_cycles_are_rejected(self):
        self.maven_fixture()
        path = "/git/ref/tags/v0.8.0-rc1"
        original = copy.deepcopy(self.api.data[path])
        for change in ({"ref": "refs/heads/v0.8.0-rc1"}, {"object": {"type": "commit", "sha": HEAD}},
                       {"object": {"type": "tree", "sha": SOURCE}}, {"object": {"type": "commit", "sha": ""}}):
            self.api.data[path] = {**original, **change}
            with self.subTest(change=change), self.assertRaises(R.Hold):
                self.maven_plan()
        tag_sha = "a" * 40
        self.api.data[path] = {**original, "object": {"type": "tag", "sha": tag_sha}}
        self.api.data["/git/tags/" + tag_sha] = {"sha": tag_sha, "object": {"type": "tag", "sha": tag_sha}}
        with self.assertRaises(R.Hold):
            self.maven_plan()

    def test_maven_tag_must_be_non_snapshot_safe_and_exactly_versioned(self):
        self.maven_fixture()
        run_path = "/actions/runs/900"
        for tag in ("main", "v", "v0.8.0-SNAPSHOT", "v0.8.0-snapshot", "v0.8.0/branch", "v0.8.0\n"):
            self.api.data[run_path]["head_branch"] = tag
            with self.subTest(tag=tag), self.assertRaises(R.Hold):
                self.maven_plan()
        self.api.data[run_path]["head_branch"] = "v0.8.0-rc1"
        path = f"/contents/gradle.properties?ref={SOURCE}"
        for raw in (b"VERSION_NAME=0.8.0\n", b"VERSION_NAME=0.8.0-rc1\nVERSION_NAME=0.8.0-rc1\n",
                    b"VERSION_NAME=0.8.0-rc1 \n", b"LATEST_PUBLISHED_VERSION=0.8.0-rc1\n"):
            self.api.data[path].update(size=len(raw), content=base64.b64encode(raw).decode("ascii"))
            with self.subTest(raw=raw), self.assertRaises(R.Hold):
                self.maven_plan()

    def test_maven_version_metadata_is_bounded_and_from_the_exact_regular_file(self):
        self.maven_fixture()
        path = f"/contents/gradle.properties?ref={SOURCE}"
        original = copy.deepcopy(self.api.data[path])
        for change in ({"type": "symlink"}, {"path": "other/gradle.properties"}, {"encoding": "none"},
                       {"size": 0}, {"size": True}, {"size": 65537}, {"size": original["size"] + 1},
                       {"content": "x" * 131073}, {"content": "not base64"}):
            self.api.data[path] = {**original, **change}
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                self.maven_plan()

    def test_maven_success_does_not_waive_existing_marker_checks_custody_or_apps(self):
        self.maven_fixture()
        original_data, original_collections = copy.deepcopy(self.api.data), copy.deepcopy(self.api.collections)
        changes = [lambda: self.api.data["/commits/" + SOURCE]["commit"].update(message="unmarked"),
            lambda: self.api.collections["/issues/99/comments"].clear(),
            lambda: self.api.collections[f"/commits/{HEAD}/check-runs?filter=all"].clear(),
            lambda: self.api.collections[f"/commits/{SOURCE}/check-runs?filter=all"].clear(),
            lambda: self.api.collections["/actions/runs/300/attempts/1/jobs"][0].update(conclusion="failure"),
            lambda: self.api.collections["/actions/runs/300/artifacts"][0].update(expired=True),
            lambda: self.api.collections["/actions/runs/300/artifacts"].pop(0),
            lambda: self.api.collections["/actions/runs/300/artifacts"].pop(),
            lambda: self.api.collections["/actions/runs/300/artifacts"].remove(next(x for x in self.api.collections["/actions/runs/300/artifacts"] if x["id"] == 5000))]
        for index, change in enumerate(changes):
            self.api.data, self.api.collections = copy.deepcopy(original_data), copy.deepcopy(original_collections)
            change()
            with self.subTest(index=index), self.assertRaises(R.Hold):
                self.maven_plan()
            self.assertEqual([], self.api.mutations)

    def test_maven_samples_publish_version_namespace_and_original_four_app_bytes(self):
        self.maven_fixture()
        plan, directory = self.maven_plan(), self.output()
        result = self.publish(self.api, plan, directory, True)
        self.assertEqual("PUBLISHED_DEVELOPMENT_PRERELEASE", result["result"])
        self.assertEqual("samples-v0.8.0-rc1", self.api.release["tag_name"])
        self.assertEqual("Development samples — 0.8.0-rc1", self.api.release["name"])
        self.assertIn("Maven Central version `0.8.0-rc1`", self.api.release["body"])
        manifest = json.loads((directory / "sample-release.json").read_bytes())
        self.assertEqual(plan["mavenPublication"], manifest["mavenPublication"])
        self.assertEqual(SOURCE, self.api.data["/git/ref/tags/v0.8.0-rc1"]["object"]["sha"])
        self.assertEqual(7, len(result["assets"]))
        for asset in result["assets"][:4]:
            with zipfile.ZipFile(io.BytesIO(self.api.files[asset["artifactId"]])) as original:
                self.assertEqual(original.read(asset["member"]), (directory / asset["file"]).read_bytes())

    def test_maven_samples_cannot_substitute_an_intel_mac_for_the_required_arm64_dmg(self):
        self.maven_fixture()
        job = next(x for x in self.modular.jobs if x["name"] == "desktop-macos / Execute component")
        self.modular.manifests["desktop-macos"]["host"].update(platform="Darwin", arch="x86_64")
        with self.assertRaises(ValueError):
            R.QUAL.manifest_identity(self.modular.manifests["desktop-macos"], SOURCE, "desktop-macos",
                self.modular.run, job, self.api.data["/actions/artifacts/5009"])
        self.assertEqual([], self.api.mutations)

    def test_maven_rerun_is_idempotent_but_still_requires_new_owner_approval(self):
        self.maven_fixture()
        plan = self.maven_plan()
        self.publish(self.api, plan, self.output(), True)
        self.api.mutations.clear()
        self.publish(self.api, plan, self.output("rerun"), True)
        self.assertEqual([], self.api.mutations)
        descriptor = self.authorization(plan)
        self.api.data["/actions/runs/400/approvals"] = []
        with self.assertRaises(R.Hold):
            R.publish(self.api, plan, self.output("no-approval"), True, descriptor)
        self.assertEqual([], self.api.mutations)

    def test_maven_source_or_publication_change_after_review_blocks_mutation(self):
        self.maven_fixture()
        plan = self.maven_plan()
        descriptor = self.authorization(plan)
        original = copy.deepcopy(self.api.data)
        changes = [lambda: self.api.data["/actions/runs/900"].update(run_attempt=2),
            lambda: self.api.data["/actions/runs/900"].update(conclusion="failure"),
            lambda: self.api.data["/git/ref/tags/v0.8.0-rc1"]["object"].update(sha=HEAD)]
        for index, change in enumerate(changes):
            self.api.data = copy.deepcopy(original)
            change()
            with self.subTest(index=index), self.assertRaises(R.Hold):
                R.publish(self.api, plan, self.output("maven-changed-" + str(index)), True, descriptor)
            self.assertEqual([], self.api.mutations)

    def test_maven_completion_is_rebound_in_admit_prepare_and_publish_entrypoints(self):
        event = self.maven_fixture()
        event_path = self.base / "event.json"
        event_path.write_bytes(R.encoded({"workflow_run": event}))
        output = self.base / "github-output"
        captured = []
        def stop_at_admit(api, publication, binding):
            captured.append((publication["source"], publication["id"], publication["attempt"], binding))
            raise R.Hold("Synthetic stop before artifact access")
        for operation, job in (("admit", "admit"), ("prepare-review", "prepare-review"), ("publish", "publish")):
            with mock.patch.dict(os.environ, {"GITHUB_EVENT_NAME": "workflow_run", "GITHUB_EVENT_PATH": str(event_path),
                    "GITHUB_JOB": job, "RUNNER_TEMP": str(self.base), "GITHUB_OUTPUT": str(output)}), \
                    mock.patch.object(R.subprocess, "run", return_value=mock.Mock(stdout=(SOURCE + "\n").encode())), \
                    mock.patch.object(R, "Api", return_value=self.api), mock.patch.object(R, "frozen_publication_plan", side_effect=stop_at_admit), \
                    mock.patch("sys.argv", ["publish-sample-release.py", operation, "--source", SOURCE,
                                           "--maven-run", "900", "--maven-attempt", "1"]), \
                    mock.patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(1, R.main())
        self.assertEqual([(SOURCE, 900, 1, None)] * 3, captured)
        self.assertEqual([], self.api.mutations)

    def test_real_api_admits_only_exact_sha_comparison_urls(self):
        api = R.Api("synthetic-fixture-token-not-a-credential")
        api.opener = mock.Mock()
        for target in (SOURCE, HEAD):
            path = f"/compare/{SOURCE}...{target}"
            expected = {"status": "identical" if target == SOURCE else "ahead",
                        "merge_base_commit": {"sha": SOURCE}}
            api.opener.open.return_value = io.BytesIO(R.encoded(expected))
            with self.subTest(target=target):
                self.assertEqual(expected, api.json(path))
                request = api.opener.open.call_args.args[0]
                self.assertEqual(R.API + R.PREFIX + path, request.full_url)
                self.assertEqual("GET", request.get_method())
                self.assertEqual("Bearer synthetic-fixture-token-not-a-credential",
                                 request.get_header("Authorization"))
                self.assertEqual({"timeout": 30}, api.opener.open.call_args.kwargs)
        self.assertEqual(2, api.opener.open.call_count)

    def test_real_api_compare_exception_does_not_admit_invalid_paths(self):
        api = R.Api("synthetic-fixture-token-not-a-credential")
        api.opener = mock.Mock()
        valid = f"/compare/{SOURCE}...{HEAD}"
        paths = (
            valid + "/files", valid + "?page=1", valid + "#fragment", valid + "\n",
            valid + "/../actions", valid + "%2f..%2factions", valid + "/%2e%2e/actions",
            f"/compare/{'A' * 40}...{HEAD}", f"/compare/{SOURCE}...{'A' * 40}",
            f"/compare/{SOURCE[:-1]}...{HEAD}", f"/compare/{SOURCE}0...{HEAD}",
            f"/compare/{SOURCE}...{'g' * 40}", f"/compare/{SOURCE}..{HEAD}",
            f"/compare/{SOURCE}....{HEAD}", f"/compare/%2f{SOURCE}...{HEAD}",
            "/../actions/runs", "/actions/../runs", valid.removeprefix("/"),
            "//other.example" + valid,
        )
        for path in paths:
            with self.subTest(path=path), self.assertRaisesRegex(R.Hold, "Invalid API path"):
                api.json(path)
        api.opener.open.assert_not_called()

    def test_real_api_preserves_ordinary_repository_query_routes(self):
        api = R.Api("synthetic-fixture-token-not-a-credential")
        api.opener = mock.Mock()
        api.opener.open.return_value = io.BytesIO(b'{"fixture":true}')
        path = "/contents/gradle.properties?ref=" + SOURCE
        self.assertEqual({"fixture": True}, api.json(path))
        api.opener.open.assert_called_once()
        request = api.opener.open.call_args.args[0]
        self.assertEqual(R.API + R.PREFIX + path, request.full_url)
        self.assertEqual("GET", request.get_method())

    def test_github_binary_transfer_keeps_json_accept_and_separate_binary_content_type(self):
        calls = []
        api = R.Api("synthetic-fixture-token-not-a-credential")
        api.opener = mock.Mock()
        api.opener.open.side_effect = lambda request, timeout: calls.append(request)
        api.open(R.API + R.PREFIX + "/actions/artifacts/1/zip", binary=True)
        api.open("https://uploads.github.com" + R.PREFIX + "/releases/1/assets?name=fixture.apk",
                 method="POST", data=b"fixture", binary=True, size=7)
        api.open("https://fixture.blob.core.windows.net/fixture", binary=True, authenticated=False)
        self.assertEqual(["application/vnd.github+json", "application/vnd.github+json", "application/octet-stream"],
                         [x.get_header("Accept") for x in calls])
        self.assertIsNone(calls[0].get_header("Content-type"))
        self.assertEqual("application/octet-stream", calls[1].get_header("Content-type"))
        self.assertIsNone(calls[2].get_header("Authorization"))
        with self.assertRaises(R.Hold):
            api.open("https://fixture.blob.core.windows.net/fixture", binary=True)


if __name__ == "__main__":
    unittest.main(failfast=True)
