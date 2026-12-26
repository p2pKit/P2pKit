#!/usr/bin/env python3
"""Component routing and real task coverage, independent of remote execution."""
import importlib.util
import hashlib
import json
import os
import signal
import threading
from contextlib import ExitStack
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('ci_component', ROOT / 'scripts/ci_component.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

class ComponentTests(unittest.TestCase):
    def test_required_tool_version_parsing_accepts_windows_crlf_not_extra_content(self):
        with tempfile.TemporaryDirectory(prefix='ci-tools-crlf-') as temporary:
            root = Path(temporary)
            for name in ('java', 'gpg', 'gradlew'):
                (root / name).write_bytes(b'public synthetic executable')
            for newline in (b'\n', b'\r\n'):
                raw = newline.join((b'Gradle 9.7.0', b'--------------------', b''))
                # Retain the original demonstrated mismatch, not a Windows claim.
                self.assertEqual(C.re.search(r'(?m)^Gradle ([0-9A-Za-z.+-]+)$',
                                             raw.decode()) is None, newline == b'\r\n')
                versions = [Mock(stdout=b'openjdk version "17.0.20.1"' + newline),
                            Mock(stdout=b'gpg (GnuPG) 2.5.22' + newline), Mock(stdout=raw)]
                with patch.object(C, 'ROOT', root), \
                        patch.object(C.shutil, 'which', side_effect=lambda name: str(root / name)), \
                        patch.object(C.subprocess, 'run', side_effect=versions), \
                        patch.dict(C.os.environ, {'CI_EVIDENCE_TOOLS_FILE': str(root / 'tools.json')}):
                    C.record_tools('jvm-windows')
                self.assertEqual(json.loads((root / 'tools.json').read_text())['gradle']['version'], '9.7.0')
            with patch.object(C, 'ROOT', root), \
                    patch.object(C.shutil, 'which', side_effect=lambda name: str(root / name)), \
                    patch.object(C.subprocess, 'run', side_effect=[Mock(stdout=b'java version "17"'),
                        Mock(stdout=b'gpg (GnuPG) 2.5.22'), Mock(stdout=b'Gradle 9.7.0 PRIVATE_SUFFIX\r\n')]), \
                    patch.dict(C.os.environ, {'CI_EVIDENCE_TOOLS_FILE': str(root / 'tools.json')}):
                with self.assertRaisesRegex(RuntimeError, '^Cannot identify required tool: gradle$'):
                    C.record_tools('jvm-windows')

    def test_all_is_complete_and_unique(self):
        rows = C.matrix('all')['include']
        self.assertEqual(len(rows), 14)
        self.assertEqual({x['component'] for x in rows}, set(C.COMPONENTS))
    def test_workflow_only_diagnostics_cannot_enter_component_matrix(self):
        for name in ('apple-issue-diagnostic', 'android-ui-diagnostic', 'android-permission-diagnostic', 'android-legacy-task-preview'):
            self.assertNotIn(name, C.COMPONENTS)
            self.assertNotIn(name, C.DIAGNOSTICS)
            for selection in (name, 'source,' + name, name + ',android'):
                with self.subTest(selection=selection), self.assertRaises(ValueError):
                    C.matrix(selection)

    def test_maintained_fourteen_matrix_is_unchanged_by_workflow_dispatch(self):
        expected = [('source', 'ubuntu-24.04', 30), ('dependencies', 'ubuntu-24.04', 45),
                    ('jvm-linux', 'ubuntu-24.04', 60), ('jvm-windows', 'windows-2025', 60),
                    ('android', 'ubuntu-24.04', 75), ('apple-arm64', 'ubuntu-24.04', 75),
                    ('apple-x64', 'ubuntu-24.04', 75), ('desktop-linux', 'ubuntu-24.04', 75),
                    ('desktop-windows', 'windows-2025', 75), ('desktop-macos', 'ubuntu-24.04', 75),
                    ('security', 'ubuntu-24.04', 30), ('compatibility', 'ubuntu-24.04', 120),
                    ('consumers', 'ubuntu-24.04', 120), ('macos-shared', 'ubuntu-24.04', 120)]
        self.assertEqual(C.matrix('all'), {'include': [dict(component=name, os=host,
                         minutes=minutes, job_minutes=minutes + 10) for name, host, minutes in expected]})

    def test_work_budget_has_explicit_job_upload_headroom(self):
        for row in C.matrix('all')['include']:
            self.assertEqual(row['job_minutes'], row['minutes'] + 10)
    def test_source_uses_actual_workflow_expression_linter(self):
        command = next(argv for name, argv in C.commands('source') if name == 'workflow-syntax')
        self.assertEqual(command[0], 'actionlint')
        self.assertIn('.github/workflows/ci-component.yml', command)
        self.assertIn('.github/workflows/publish-maven-central.yml', command)

    def test_source_runs_scalable_io_receipt_controls(self):
        self.assertEqual(dict(C.commands('source'))['check-rpc-scalable-io-test.py'],
                         [C.sys.executable, '-B', 'scripts/tests/check-rpc-scalable-io-test.py', '-v'])

    def test_source_runs_kotlin_style_gate_and_evidence_admits_it(self):
        self.assertEqual(dict(C.commands('source'))['kotlin-style'],
                         ['bash', 'scripts/tests/check-kotlin-style.sh'])
        evidence_spec = importlib.util.spec_from_file_location('kotlin_style_evidence', ROOT / 'scripts/ci_evidence.py')
        evidence = importlib.util.module_from_spec(evidence_spec)
        with patch.object(C.sys, 'path', [str(ROOT / 'scripts'), *C.sys.path]):
            evidence_spec.loader.exec_module(evidence)
        self.assertIn('kotlin-style', evidence.TASK_NAMES)

    def test_mobile_mac_preparation_controls_are_once_source_routed_and_evidence_admitted(self):
        names = ('rpc-capacity-evidence-test.py', 'run-rpc-capacity-lab-test.py',
                 'rpc-capacity-macos-stage-test.py', 'rpc-mobile-capacity-test.py',
                 'rpc-mobile-commands-test.py', 'rpc-ios-usb-test.py',
                 'run-rpc-mobile-capacity-test.py', 'rpc-mobile-mac-control-test.py',
                 'rpc-darwin-capacity-test.py', 'run-rpc-mac-campaign-test.py',
                 'run-rpc-phone-ios-controls-test.py', 'run-rpc-ios-handoff-test.py',
                 'prepare-macos-rpc-desktop-test.py', 'package-rpc-preview-test.py')
        commands = C.commands('source')
        evidence_spec = importlib.util.spec_from_file_location('mobile_mac_ci_evidence', ROOT / 'scripts/ci_evidence.py')
        evidence = importlib.util.module_from_spec(evidence_spec)
        with patch.object(C.sys, 'path', [str(ROOT / 'scripts'), *C.sys.path]):
            evidence_spec.loader.exec_module(evidence)
        for name in names:
            self.assertEqual([argv for task, argv in commands if task == name],
                             [[C.sys.executable, '-B', 'scripts/tests/' + name, '-v']])
            self.assertTrue((ROOT / 'scripts/tests' / name).is_file())
            self.assertIn(name, evidence.TASK_NAMES)
    def test_retained_publication_security_controls_are_in_source_component(self):
        expected = {
            'release-tag-controls': 'check-release-tag',
            'release-identity-controls': 'check-release-identity',
            'maven-environment-controls': 'check-maven-release-environment',
            'maven-namespace-controls': 'check-maven-namespace-access',
            'maven-coordinate-controls': 'check-maven-central-version',
            'maven-upload-controls': 'publish-central-portal-bundle'}
        actual = dict(C.commands('source'))
        for name, script in expected.items():
            self.assertEqual(actual[name], ['bash', 'scripts/tests/' + script + '-test.sh'])

    def test_signed_original_and_recovery_regressions_are_run_offline_in_source(self):
        actual = dict(C.commands('source'))
        for name in ('central-bundle-evidence-test.py', 'maven-recovery-test.py', 'verify-rpc-windows-jdk21-test.py', 'check-rpc-windows-packaging-test.py',
                     'inspect-rpc-windows-package-test.py', 'verify-rpc-windows-app-image-test.py',
                     'verify-rpc-windows-msi-payload-test.py', 'check-rpc-windows-image-runtime-test.py'):
            self.assertEqual(actual[name], [C.sys.executable, '-B', 'scripts/tests/' + name, '-v'])
        evidence_spec = importlib.util.spec_from_file_location('ci_evidence_routes', ROOT / 'scripts/ci_evidence.py')
        evidence = importlib.util.module_from_spec(evidence_spec)
        with patch.object(C.sys, 'path', [str(ROOT / 'scripts'), *C.sys.path]):
            evidence_spec.loader.exec_module(evidence)
        self.assertTrue(set(actual) <= evidence.TASK_NAMES)

    def test_publication_deadlines_latest_contract_and_owned_jdk_controls_are_source_routed(self):
        expected = {
            'check-rpc-hosted-validation-test.py': [C.sys.executable, '-B', 'scripts/tests/check-rpc-hosted-validation-test.py', '-v'],
            'central-http-test.py': [C.sys.executable, '-B', 'scripts/tests/central-http-test.py', '-v'],
            'kotlin-toolchain-controls': ['bash', 'scripts/tests/check-kotlin-toolchain-policy-test.sh'],
            'published-consumer-controls': [C.sys.executable, '-B', 'scripts/tests/audit-consumer-test.py',
                                            '-v', '-k', 'latest_published', '-k', 'pipeline'],
        }
        commands = C.commands('source')
        for name, argv in expected.items():
            self.assertEqual([command for task, command in commands if task == name], [argv])
        evidence_spec = importlib.util.spec_from_file_location('publication_evidence', ROOT / 'scripts/ci_evidence.py')
        evidence = importlib.util.module_from_spec(evidence_spec)
        with patch.object(C.sys, 'path', [str(ROOT / 'scripts'), *C.sys.path]):
            evidence_spec.loader.exec_module(evidence)
        self.assertTrue(set(expected) <= evidence.TASK_NAMES)

    def test_whole_ownership_deadline_suite_is_mandatory_source_task(self):
        name = 'audit-process-drain-deadline-test.py'
        commands = C.commands('source')
        self.assertEqual([argv for task, argv in commands if task == name],
                         [[C.sys.executable, '-B', 'scripts/tests/' + name, '-v']])
        self.assertTrue((ROOT / 'scripts/tests' / name).is_file())
        evidence_spec = importlib.util.spec_from_file_location('drain_ci_evidence', ROOT / 'scripts/ci_evidence.py')
        evidence = importlib.util.module_from_spec(evidence_spec)
        with patch.object(C.sys, 'path', [str(ROOT / 'scripts'), *C.sys.path]):
            evidence_spec.loader.exec_module(evidence)
        self.assertIn(name, evidence.TASK_NAMES)

    def test_issue_acceptance_offline_controls_are_mandatory_source_tasks(self):
        names = ('apple-issue-validation-test.py', 'run-android-ui-validation-test.py',
                 'tcp-nodelay-latency-test.py', 'protocol-ping-latency-test.py', 'run-rpc-qualification-test.py',
                 'run-jmdns-interpreter-diagnostic-test.py', 'run-android-permission-validation-test.py',
                 'swift-jvm-transfer-test.py', 'run-android-art-smoke-test.py')
        commands = C.commands('source')
        evidence_spec = importlib.util.spec_from_file_location('issue_ci_evidence', ROOT / 'scripts/ci_evidence.py')
        evidence = importlib.util.module_from_spec(evidence_spec)
        with patch.object(C.sys, 'path', [str(ROOT / 'scripts'), *C.sys.path]):
            evidence_spec.loader.exec_module(evidence)
        for name in names:
            self.assertEqual([argv for task, argv in commands if task == name],
                             [[C.sys.executable, '-B', 'scripts/tests/' + name, '-v']])
            self.assertTrue((ROOT / 'scripts/tests' / name).is_file())
            self.assertIn(name, evidence.TASK_NAMES)

    def test_windows_packaging_runs_real_static_rpc_inspection_after_installer(self):
        commands = C.commands('desktop-windows')
        self.assertEqual(commands[-2], ('rpc-windows-package-inspection',
                         [C.sys.executable, '-B', 'scripts/inspect-rpc-windows-package.py']))
        self.assertEqual(commands[-3][0], 'desktop-tests-and-installer')
        self.assertEqual(commands[-1], ('rpc-windows-runtime-readback',
                         [C.sys.executable, '-B', 'scripts/check-rpc-windows-image-runtime.py']))
        for component in ('desktop-macos', 'desktop-linux', 'jvm-windows'):
            self.assertNotIn('rpc-windows-package-inspection', dict(C.commands(component)))
            self.assertNotIn('rpc-windows-runtime-readback', dict(C.commands(component)))
        with tempfile.TemporaryDirectory(prefix='ci-no-rpc-packaging-') as temporary, \
                patch.object(C, 'ROOT', Path(temporary)):
            self.assertNotIn('rpc-windows-package-inspection', dict(C.commands('desktop-windows')))
            self.assertNotIn('rpc-windows-runtime-readback', dict(C.commands('desktop-windows')))

    def test_windows_gradle_work_retains_actual_toolchain_selection_logs(self):
        for component, task in (('jvm-windows', 'jvm-tests'),
                                ('desktop-windows', 'desktop-tests-and-installer'),
                                ('jvm-linux', 'jvm-tests'),
                                ('desktop-macos', 'desktop-tests-and-installer')):
            with self.subTest(component=component):
                argv = dict(C.commands(component))[task]
                self.assertEqual(argv.count('--info'), int(component.endswith('-windows')))
                self.assertNotIn('--warning-mode', argv)
                self.assertNotIn('-Dorg.gradle.warning.mode=none', argv)

    def test_single_is_independent(self):
        self.assertEqual([x['component'] for x in C.matrix('android')['include']], ['android'])

    def test_windows_installer_executes_all_diagnostics_ownership_tests_once(self):
        task = ':p2p-sample-diagnostics:test'
        with tempfile.TemporaryDirectory(prefix='ci-diagnostics-routing-') as temporary:
            # Diagnostics is an existing sample, independent of optional RPC.
            with patch.object(C, 'ROOT', Path(temporary)):
                for rpc_present in (False, True):
                    if rpc_present:
                        (Path(temporary) / 'samples/p2p-sample-rpc').mkdir(parents=True)
                    for component in ('desktop-windows', 'desktop-linux', 'desktop-macos'):
                        command = dict(C.commands(component))['desktop-tests-and-installer']
                        self.assertEqual(command.count(task), int(component == 'desktop-windows'))
                        self.assertNotIn('--tests', command)
                        self.assertIn(':p2p-sample-desktop:check', command)
                        self.assertIn(':p2p-sample-desktop-ui:test', command)
                        if component == 'desktop-windows':
                            self.assertLess(command.index(task), command.index(':p2p-sample-desktop-ui:packageMsi'))

    def test_unknown_duplicate_empty_refused(self):
        for value in ['', 'android,android', 'bogus', 'source,']:
            with self.subTest(value=value), self.assertRaises(ValueError): C.matrix(value)
    def test_gradle_calls_are_strict_and_cache_free(self):
        for component in C.COMPONENTS:
            for name, argv in C.commands(component):
                if 'gradlew' in argv[0]:
                    self.assertIn('--dependency-verification', argv)
                    self.assertIn('strict', argv)
                    self.assertIn('--no-build-cache', argv)
                    self.assertIn('--no-configuration-cache', argv)
    def test_rpc_library_and_sample_preserve_native_host_and_android_coverage(self):
        with tempfile.TemporaryDirectory(prefix='ci-rpc-routing-') as temporary:
            root = Path(temporary)
            with patch.object(C, 'ROOT', root):
                for component in ('jvm-linux', 'jvm-windows', 'android'):
                    self.assertFalse(any(':p2p-sample-rpc:' in arg
                                         for _, argv in C.commands(component) for arg in argv))
                (root / 'library/p2p-rpc').mkdir(parents=True)
                (root / 'samples/p2p-sample-rpc').mkdir(parents=True)
                for component in ('jvm-linux', 'jvm-windows'):
                    tasks = dict(C.commands(component))['jvm-tests']
                    self.assertEqual(tasks.count(':p2p-rpc:jvmTest'), 1)
                    self.assertEqual(tasks.count(':p2p-sample-rpc:jvmTest'), 1)
                    self.assertNotIn('--tests', tasks)
                tasks = C.commands('android')[0][1]
                self.assertEqual(tasks.count(':p2p-rpc:testAndroidHostTest'), 1)
                self.assertEqual(tasks.count(':p2p-sample-rpc:testAndroidHostTest'), 1)
                self.assertNotIn('--tests', tasks)

    def test_protected_development_fixture_is_explicit_windows_only_and_preserves_tasks(self):
        flag = '-Pp2pkit.rpc.windows.protectedDevelopmentFixture=true'
        with tempfile.TemporaryDirectory(prefix='ci-rpc-protected-') as temporary:
            root = Path(temporary)
            with patch.object(C, 'ROOT', root):
                for present in (False, True):
                    if present:
                        (root / 'samples/p2p-sample-rpc').mkdir(parents=True)
                    for component in C.COMPONENTS:
                        commands = C.commands(component)
                        self.assertEqual(sum(argv.count(flag) for _, argv in commands),
                                         int(present and component == 'jvm-windows'))
                    commands = dict(C.commands('jvm-windows'))
                    self.assertEqual(commands['jvm-tests'].count(':p2p-core:jvmTest'), 1)
                    self.assertEqual(commands['jvm-tests'].count(':p2p-transport-lan:jvmTest'), 1)
                    self.assertEqual(commands['jvm-tests'].count(':p2p-network-provisioning-desktop:test'), 1)
                    self.assertEqual(commands['jvm-tests'].count(':p2p-sample-rpc:jvmTest'), int(present))
                    self.assertNotIn('--tests', commands['jvm-tests'])
                    self.assertIn('supervisor-controls', commands)

    def test_additional_host_supervisor_route_has_exact_seven_genuine_cases(self):
        import ast
        evidence = ast.parse((ROOT / 'scripts/tests/ci-evidence-test.py').read_text())
        methods = {node.name for cls in evidence.body if isinstance(cls, ast.ClassDef) and cls.name == 'EvidenceTests'
                   for node in cls.body if isinstance(node, ast.FunctionDef)}
        expected = ('test_real_success_captures_both_private_streams_and_known_close',
                    'test_real_nonzero_is_preserved_and_not_relabelled_pass',
                    'test_real_timeout_retires_original_child',
                    'test_real_leader_exit_does_not_leave_child_writing',
                    'test_real_output_limit_is_enforced_during_capture',
                    'test_actual_scope_failed_postspawn_still_closes_original_pipes',
                    'test_real_cancellation_is_not_pass')
        self.assertTrue(set(expected) <= methods)
        self.assertEqual(C.SUPERVISOR_TESTS, tuple('EvidenceTests.' + name for name in expected))
        for component in C.COMPONENTS:
            selected = [(name, argv) for name, argv in C.commands(component) if name == 'supervisor-controls']
            self.assertEqual(len(selected), int(component == 'jvm-windows'))
            if selected:
                self.assertEqual(C.commands(component)[0], selected[0])
                self.assertEqual(selected[0][1], [C.sys.executable, '-B', 'scripts/tests/ci-evidence-test.py',
                                                 '-v', *C.SUPERVISOR_TESTS])

    def test_windows_installer_retains_existing_rpc_preview_adapter_only_when_present(self):
        flag = '-Pp2pkit.rpc.windows.previewAdapter=true'
        with tempfile.TemporaryDirectory(prefix='ci-rpc-package-') as temporary:
            root = Path(temporary)
            with patch.object(C, 'ROOT', root):
                for present in (False, True):
                    if present:
                        (root / 'samples/p2p-sample-rpc').mkdir(parents=True)
                    for component in ('desktop-linux', 'desktop-windows', 'desktop-macos'):
                        argv = dict(C.commands(component))['desktop-tests-and-installer']
                        self.assertEqual(argv.count(flag), int(present and component == 'desktop-windows'))
                        self.assertIn(':p2p-sample-desktop-ui:createDistributable', argv)
                        self.assertNotIn('--tests', argv)

    def test_native_platform_acceptance_preserved(self):
        self.assertIn('ios-arm64', C.commands('apple-arm64')[0][1])
        self.assertEqual(C.COMPONENTS['macos-shared'], ('ubuntu-24.04', 120))
        self.assertEqual(C.commands('macos-shared')[0][0], 'shared-platform-tests')
        self.assertEqual(C.commands('macos-shared')[1][0], 'macos-jvm-jni-cross-build')
        self.assertIn('ios-x64', C.commands('apple-x64')[0][1])
        self.assertEqual(C.COMPONENTS['apple-x64'][0], 'ubuntu-24.04')
    def test_all_installers_have_real_producer(self):
        for component, task in [('android', ':p2p-sample-android:assembleDebug'),
                                ('desktop-linux', ':p2p-sample-desktop-ui:packageDeb'),
                                ('desktop-windows', ':p2p-sample-desktop-ui:packageMsi'),
                                ('desktop-macos', 'scripts/build-desktop-macos-on-linux.py')]:
            self.assertTrue(any(task in argv for _, argv in C.commands(component)))
    def test_swift_ui_uses_exact_reviewed_runtime_and_retains_launcher_controls(self):
        command = dict(C.commands('compatibility'))['swift-ui']
        self.assertEqual(command[:2], ['bash', 'scripts/darwinkit-build-ios-app.sh'])
        self.assertEqual(dict(C.commands('source'))['ios-launcher-controls'],
                         ['bash', 'scripts/tests/run-ios-app-test.sh'])

    def test_compatibility_has_actual_checks(self):
        names = {x[0] for x in C.commands('compatibility')}
        self.assertTrue({'abi-graph', 'api-abi', 'documentation', 'sbom', 'publication-shape',
                         'signed-bundle-test', 'xcframework', 'minimum-apple-os', 'swift-ui'} <= names)
        self.assertNotIn('isolated-consumers', names)
    def test_complete_consumers_are_independent_mandatory_and_keep_cleanup(self):
        self.assertEqual(C.COMPONENTS['consumers'], ('ubuntu-24.04', 120))
        self.assertEqual(C.commands('consumers'),
                         [('isolated-consumers', ['bash', 'scripts/check-published-consumers.sh'])])
        spec = importlib.util.spec_from_file_location('component_qualification', ROOT / 'scripts/ci_qualification.py')
        qualification = importlib.util.module_from_spec(spec); spec.loader.exec_module(qualification)
        self.assertEqual(set(C.COMPONENTS), set(qualification.COMPONENTS))
        self.assertEqual({name: row[0] for name, row in C.COMPONENTS.items()}, qualification.RUNNERS)
        for component in ('desktop-macos', 'compatibility', 'apple-arm64', 'apple-x64', 'consumers', 'macos-shared'):
            self.assertEqual(C.COMPONENTS[component][0], 'ubuntu-24.04')
        for status, stopped in ((0, 0), (7, 0), (0, 9), (7, 9)):
            code, report, calls, error = self.execute_model([Mock(returncode=status), Mock(returncode=stopped)],
                                                           component='consumers')
            self.assertIsNone(error)
            self.assertEqual(code, status or stopped)
            self.assertEqual(report['tasks'], [{'task': 'actual-tests', 'exitCode': status},
                                               {'task': 'gradle-stop', 'exitCode': stopped}])
            self.assertEqual(calls[-1].args[0][-1], '--stop')
            self.assertEqual(calls[-1].kwargs['timeout'], 90)

    def test_consumers_record_exact_xcode_when_present(self):
        with tempfile.TemporaryDirectory(prefix='consumer-tool-model-') as temporary:
            root = Path(temporary)
            for name in ('java', 'gpg', 'gradlew', 'xcodebuild'):
                (root / name).write_bytes(b'synthetic public tool')
            for component in ("consumers", "published-consumers-diagnostic", "consumers-pom-diagnostic", "jmdns-diagnostic", "macos-shared"):
                for version in ('26.6', '26.3'):
                    versions = [Mock(stdout=b'openjdk version "17"'), Mock(stdout=b'gpg (GnuPG) 2.5.22'),
                                Mock(stdout=b'Gradle 9.7.0\n'), Mock(stdout=('Xcode ' + version + '\nBuild version synthetic\n').encode())]
                    target = root / 'tools.json'
                    target.unlink(missing_ok=True)
                    with patch.object(C, 'ROOT', root), \
                            patch.object(C.shutil, 'which', side_effect=lambda name: str(root / name)), \
                            patch.object(C.subprocess, 'run', side_effect=versions), \
                            patch.dict(C.os.environ, {'CI_EVIDENCE_TOOLS_FILE': str(target)}):
                        C.record_tools(component)
                        self.assertEqual(json.loads(target.read_text())['xcode']['version'], version)

    def assert_no_publish_or_bootstrap_commands(self, commands):
        text = str(commands)
        self.assertNotIn('initial-recipient', text)
        # Match the production script, not the separate offline -test.sh fixture.
        # Inspect all arguments, including shell strings and --script= wrappers.
        self.assertNotRegex(text, r'(?<![\w.-])publish-central-portal-bundle\.sh(?![\w.-])')
        self.assertNotIn('publishAllPublications', text)

    def test_no_publish_or_bootstrap_commands(self):
        for c in C.COMPONENTS:
            self.assert_no_publish_or_bootstrap_commands(C.commands(c))

    def test_publisher_guard_allows_only_fixture_not_wrapped_production(self):
        self.assert_no_publish_or_bootstrap_commands([
            ('fixture', ['bash', 'scripts/tests/publish-central-portal-bundle-test.sh'])])
        for argv in (
                ['scripts/publish-central-portal-bundle.sh'],
                ['bash', 'scripts/publish-central-portal-bundle.sh'],
                ['wrapper', '--script=scripts/publish-central-portal-bundle.sh'],
                ['wrapper', r'--script=C:\source\scripts\publish-central-portal-bundle.sh'],
                ['bash', '-c', 'exec scripts/publish-central-portal-bundle.sh "$@"'],
                ['./gradlew', ':p2p-core:publishAllPublicationsToMavenCentralRepository'],
                ['wrapper', '--script=scripts/initial-recipient-upload.py']):
            with self.subTest(argv=argv), self.assertRaises(AssertionError):
                self.assert_no_publish_or_bootstrap_commands([('forbidden', argv)])

    def execute_model(self, results, *, component='jvm-linux', tool_error=None, command_rows=None):
        with tempfile.TemporaryDirectory(prefix='ci-component-model-') as temp:
            root = Path(temp)
            with patch.object(C, 'ROOT', root), patch.object(C, 'record_tools', side_effect=tool_error), \
                    patch.object(C, 'commands', return_value=command_rows if command_rows is not None else
                                 [('actual-tests', ['synthetic-test'])]), \
                    patch.object(C.subprocess, 'run', side_effect=results) as invoked, \
                    patch.dict(C.os.environ, {'RUNNER_TEMP': temp}):
                error = None
                try:
                    code = C.execute(component)
                except RuntimeError as caught:
                    error, code = caught, None
                report = json.loads((root / 'build/reports/ci-component' / (component + '.json')).read_text())
                return code, report, invoked.call_args_list, error

    def test_bundle_diagnostic_explicit_only_and_never_in_required_all(self):
        self.assertEqual(C.DIAGNOSTICS, {'bundle-diagnostic': ('ubuntu-24.04', 60), 'jmdns-diagnostic': ('ubuntu-24.04', 30),
                                       'published-consumers-diagnostic': ('ubuntu-24.04', 120),
                                       'consumers-pom-diagnostic': ('ubuntu-24.04', 60),
                                       'apple-keyboard-diagnostic': ('ubuntu-24.04', 60)})
        self.assertEqual(len(C.COMPONENTS), 14)
        self.assertNotIn('bundle-diagnostic', C.COMPONENTS)
        self.assertEqual({row['component'] for row in C.matrix('all')['include']}, set(C.COMPONENTS))
        self.assertEqual(C.matrix('bundle-diagnostic'), {'include': [{'component': 'bundle-diagnostic',
                         'os': 'ubuntu-24.04', 'minutes': 60, 'job_minutes': 70}]})
        for invalid in ('bundle-diagnostic,source', 'compatibility,bundle-diagnostic',
                        'bundle-diagnostic,bundle-diagnostic', 'all,bundle-diagnostic'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                C.matrix(invalid)

    def test_pom_diagnostic_is_explicit_only_and_preserves_original_failure_and_cleanup(self):
        self.assertEqual(C.matrix('consumers-pom-diagnostic'), {'include': [{'component': 'consumers-pom-diagnostic',
                         'os': 'ubuntu-24.04', 'minutes': 60, 'job_minutes': 70}]})
        self.assertNotIn('consumers-pom-diagnostic', C.COMPONENTS)
        self.assertEqual(len(C.matrix('all')['include']), 14)
        self.assertEqual(C.commands('consumers-pom-diagnostic'), [('published-pom-diagnostic',
                         ['bash', 'scripts/check-published-consumers.sh', '--pom-diagnostic'])])
        self.assertEqual(C.commands('consumers'), [('isolated-consumers',
                         ['bash', 'scripts/check-published-consumers.sh'])])
        for invalid in ('consumers-pom-diagnostic,source', 'all,consumers-pom-diagnostic'):
            with self.assertRaises(ValueError):
                C.matrix(invalid)
        for status, stopped in ((0, 0), (7, 0), (0, 9), (7, 9)):
            code, report, calls, error = self.execute_model([Mock(returncode=status), Mock(returncode=stopped)],
                                                           component='consumers-pom-diagnostic')
            self.assertIsNone(error)
            self.assertEqual(code, status or stopped)
            self.assertEqual(report['tasks'], [{'task': 'actual-tests', 'exitCode': status},
                                               {'task': 'gradle-stop', 'exitCode': stopped}])
            self.assertEqual(calls[-1].args[0][-1], '--stop')
            self.assertEqual(calls[-1].kwargs['timeout'], 90)
            self.assertEqual(len(calls), 2)

    def test_keyboard_diagnostic_selects_real_input_tests_without_qualification_credit(self):
        name = 'apple-keyboard-diagnostic'
        self.assertEqual(C.matrix(name), {'include': [{'component': name,
                         'os': 'ubuntu-24.04', 'minutes': 60, 'job_minutes': 70}]})
        self.assertEqual(C.commands(name), [('keyboard-readiness-diagnostic',
            ['env', 'SIM_RUNTIME=com.apple.CoreSimulator.SimRuntime.iOS-26-5', 'bash',
             'scripts/run-ios-ui-tests.sh', 'run-keyboard-readiness'])])
        self.assertNotIn(name, C.COMPONENTS)
        self.assertEqual(len(C.matrix('all')['include']), 14)
        for invalid in (name + ',source', 'all,' + name):
            with self.assertRaises(ValueError):
                C.matrix(invalid)
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        for job in ('qualify:', 'complete-gate:'):
            block = workflow.split('  ' + job, 1)[1].split('    runs-on:', 1)[0]
            self.assertIn("inputs.component != 'apple-keyboard-diagnostic'", block)
        for status, stopped in ((0, 0), (7, 0), (0, 9), (7, 9)):
            code, report, calls, error = self.execute_model([Mock(returncode=status), Mock(returncode=stopped)],
                                                           component=name)
            self.assertIsNone(error)
            self.assertEqual(code, status or stopped)
            self.assertEqual(report['tasks'], [{'task': 'actual-tests', 'exitCode': status},
                                               {'task': 'gradle-stop', 'exitCode': stopped}])
            self.assertEqual(calls[-1].args[0][-1], '--stop')

    def test_published_consumer_diagnostic_has_fixed_remote_scope_and_preserves_failure_cleanup(self):
        name = 'published-consumers-diagnostic'
        self.assertEqual(C.matrix(name), {'include': [{'component': name,
                         'os': 'ubuntu-24.04', 'minutes': 120, 'job_minutes': 130}]})
        self.assertNotIn(name, C.COMPONENTS)
        self.assertEqual(len(C.matrix('all')['include']), 14)
        self.assertEqual(C.commands(name), [(name, ['env',
            'P2PKIT_CONSUMER_REPOSITORY_URL=https://repo.maven.apache.org/maven2',
            'bash', 'scripts/check-published-consumers.sh', '--latest-published'])])
        self.assertEqual(C.commands('consumers'), [('isolated-consumers',
                         ['bash', 'scripts/check-published-consumers.sh'])])
        evidence_spec = importlib.util.spec_from_file_location('ci_evidence_remote_routes', ROOT / 'scripts/ci_evidence.py')
        evidence = importlib.util.module_from_spec(evidence_spec)
        with patch.object(C.sys, 'path', [str(ROOT / 'scripts'), *C.sys.path]):
            evidence_spec.loader.exec_module(evidence)
        self.assertTrue({task for task, argv in C.commands(name)} <= evidence.TASK_NAMES)
        for invalid in (name + ',source', 'all,' + name, name + ',' + name):
            with self.assertRaises(ValueError):
                C.matrix(invalid)
        for status, stopped in ((0, 0), (7, 0), (0, 9), (7, 9)):
            code, report, calls, error = self.execute_model([Mock(returncode=status), Mock(returncode=stopped)],
                                                           component=name)
            self.assertIsNone(error)
            self.assertEqual(code, status or stopped)
            self.assertEqual(report['tasks'], [{'task': 'actual-tests', 'exitCode': status},
                                               {'task': 'gradle-stop', 'exitCode': stopped}])
            self.assertEqual(calls[-1].args[0][-1], '--stop')
            self.assertEqual(calls[-1].kwargs['timeout'], 90)
            self.assertEqual(len(calls), 2)

    def test_jmdns_interpreter_bridge_precedes_unchanged_close_acceptance(self):
        commands = C.commands('jmdns-diagnostic')
        self.assertEqual(commands[0], ('jmdns-interpreter-diagnostic',
                         [C.sys.executable, '-B', 'scripts/run-jmdns-interpreter-diagnostic.py']))
        self.assertEqual(len(commands), 2)
        for component in C.COMPONENTS:
            self.assertNotIn('jmdns-interpreter-diagnostic', dict(C.commands(component)))

    def test_jmdns_bridge_failure_is_not_masked_and_still_stops_gradle(self):
        commands = C.commands('jmdns-diagnostic')
        for probe, close, stop in ((0, 0, 0), (7, 0, 0), (0, 9, 0), (7, 0, 11), (0, 0, 11)):
            exits = [probe] + ([close] if probe == 0 else []) + [stop]
            names = ['jmdns-interpreter-diagnostic'] + (['jmdns-close-tests'] if probe == 0 else []) + ['gradle-stop']
            code, report, calls, error = self.execute_model([Mock(returncode=x) for x in exits],
                component='jmdns-diagnostic', command_rows=commands)
            self.assertIsNone(error)
            self.assertEqual(code, probe or close or stop)
            self.assertEqual(report['tasks'], [dict(task=name, exitCode=exit_code)
                                               for name, exit_code in zip(names, exits)])
            self.assertEqual(calls[0].args[0], commands[0][1])
            if probe == 0:
                self.assertEqual(calls[1].args[0], commands[1][1])
            self.assertEqual(calls[-1].args[0][-1], '--stop')
            self.assertEqual(calls[-1].kwargs['timeout'], 90)

    def test_jmdns_diagnostic_is_focused_independent_and_preserves_failure_cleanup(self):
        self.assertEqual(C.matrix('jmdns-diagnostic'), {'include': [{'component': 'jmdns-diagnostic',
                         'os': 'ubuntu-24.04', 'minutes': 30, 'job_minutes': 40}]})
        self.assertNotIn('jmdns-diagnostic', C.COMPONENTS)
        self.assertEqual(len(C.matrix('all')['include']), 14)
        for invalid in ('jmdns-diagnostic,source', 'bundle-diagnostic,jmdns-diagnostic',
                        'jmdns-diagnostic,jmdns-diagnostic', 'all,jmdns-diagnostic'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                C.matrix(invalid)
        command = C.commands('jmdns-diagnostic')
        self.assertEqual(len(command), 2)
        self.assertEqual(command[1][0], 'jmdns-close-tests')
        self.assertEqual(command[1][1][1:], [*C.FLAGS, ':p2p-transport-lan:jvmTest', '--tests',
                         'dev.p2pkit.transport.lan.JmdnsCloseLifecycleTest'])
        self.assert_no_publish_or_bootstrap_commands(command)
        for status, stopped in ((0, 0), (7, 0), (0, 9), (7, 9)):
            code, report, calls, error = self.execute_model([Mock(returncode=status), Mock(returncode=stopped)],
                                                           component='jmdns-diagnostic')
            self.assertIsNone(error)
            self.assertEqual(code, status or stopped)
            self.assertEqual(report['tasks'], [{'task': 'actual-tests', 'exitCode': status},
                                               {'task': 'gradle-stop', 'exitCode': stopped}])
            self.assertEqual(calls[-1].args[0][-1], '--stop')
            self.assertEqual(calls[-1].kwargs['timeout'], 90)
            self.assertEqual(len(calls), 2)

    def test_bundle_diagnostic_is_only_existing_disposable_test_and_cli_can_list_without_execution(self):
        command = [('signed-bundle-test', ['bash', 'scripts/tests/build-central-portal-bundle-test.sh'])]
        self.assertEqual(C.commands('bundle-diagnostic'), command)
        self.assertEqual(dict(C.commands('compatibility'))['signed-bundle-test'], command[0][1])
        self.assert_no_publish_or_bootstrap_commands(command)
        listed = subprocess.run([C.sys.executable, '-I', '-S', '-B', str(ROOT / 'scripts/ci_component.py'),
                                 'bundle-diagnostic', '--list-commands'], capture_output=True, check=True, timeout=10)
        self.assertEqual(json.loads(listed.stdout), [['signed-bundle-test', command[0][1]]])
        self.assertEqual(listed.stderr, b'')

    def test_bundle_diagnostic_retains_bounded_stop_and_original_failure(self):
        for status, stopped in ((0, 0), (7, 0), (0, 9), (7, 9)):
            code, report, calls, error = self.execute_model([Mock(returncode=status), Mock(returncode=stopped)],
                                                           component='bundle-diagnostic')
            self.assertIsNone(error)
            self.assertEqual(code, status or stopped)
            self.assertEqual(report['tasks'], [{'task': 'actual-tests', 'exitCode': status},
                                               {'task': 'gradle-stop', 'exitCode': stopped}])
            self.assertEqual(calls[-1].args[0][-1], '--stop')
            self.assertEqual(calls[-1].kwargs['timeout'], 90)
            self.assertEqual(len(calls), 2)

    def test_bundle_diagnostic_records_actual_selected_xcode_identity(self):
        with tempfile.TemporaryDirectory(prefix='bundle-tools-model-') as temporary:
            root = Path(temporary).resolve()
            for name in ('java', 'gpg', 'gradlew', 'xcodebuild'):
                (root / name).write_bytes(b'public synthetic executable')
            versions = [Mock(stdout=b'openjdk version "17.0.20.1"'), Mock(stdout=b'gpg (GnuPG) 2.5.22'),
                        Mock(stdout=b'Gradle 9.7.0\n'), Mock(stdout=b'Xcode 26.5\nBuild version 17F1\n')]
            with patch.object(C, 'ROOT', root), \
                    patch.object(C.shutil, 'which', side_effect=lambda name: str(root / name)), \
                    patch.object(C.subprocess, 'run', side_effect=versions) as invoked, \
                    patch.dict(C.os.environ, {'CI_EVIDENCE_TOOLS_FILE': str(root / 'tools.json')}):
                C.record_tools('bundle-diagnostic')
            recorded = json.loads((root / 'tools.json').read_text())
            self.assertEqual(set(recorded), {'java', 'gpg', 'gradle', 'xcode'})
            self.assertEqual(recorded['xcode'], {'version': '26.5',
                             'executableSha256': C.hashlib.sha256(b'public synthetic executable').hexdigest()})
            self.assertEqual(invoked.call_args_list[-1].args[0], [str(root / 'xcodebuild'), '-version'])

    def test_intel_transaction_wraps_original_native_then_stop_then_restore(self):
        with patch.object(C.platform, 'system', return_value='Darwin'):
            code, report, calls, error = self.execute_model([Mock(returncode=0) for _ in range(4)], component='apple-x64')
        self.assertIsNone(error)
        self.assertEqual(code, 0)
        self.assertEqual([row['task'] for row in report['tasks']],
                         ['intel-advertising-prepare', 'actual-tests', 'gradle-stop', 'intel-advertising-restore'])
        for index, phase in ((0, 'prepare'), (3, 'restore')):
            self.assertEqual(calls[index].args[0], [C.sys.executable, '-I', '-S', '-B',
                                                  'scripts/with-intel-bonjour-advertising.py', phase])
            self.assertEqual(calls[index].kwargs['timeout'], 150)
        self.assertEqual(calls[2].kwargs['timeout'], 90)

    def test_intel_failed_preparation_does_not_launch_product_but_restores_after_stop(self):
        for prepare, expected in ((Mock(returncode=7), 7),
                                  (subprocess.TimeoutExpired(['prepare'], 150), 124),
                                  (OSError('synthetic prepare unavailable'), 125)):
            with self.subTest(expected=expected), patch.object(C.platform, 'system', return_value='Darwin'):
                code, report, calls, error = self.execute_model([prepare, Mock(returncode=0), Mock(returncode=9)],
                                                               component='apple-x64')
                self.assertIsNone(error)
                self.assertEqual((code, report['exitCode']), (expected, expected))
                self.assertEqual([row['task'] for row in report['tasks']],
                                 ['intel-advertising-prepare', 'gradle-stop', 'intel-advertising-restore'])
                self.assertEqual(report['tasks'][-1]['exitCode'], 9)

    def test_intel_product_stop_and_restore_failures_never_become_pass(self):
        with patch.object(C.platform, 'system', return_value='Darwin'):
            for outcomes, expected in (((0, 7, 9, 11), 7), ((0, 0, 9, 11), 9), ((0, 0, 0, 11), 11)):
                code, report, calls, error = self.execute_model([Mock(returncode=value) for value in outcomes],
                                                               component='apple-x64')
                self.assertIsNone(error)
                self.assertEqual((code, report['exitCode']), (expected, expected))
                self.assertEqual([row['task'] for row in report['tasks']],
                                 ['intel-advertising-prepare', 'actual-tests', 'gradle-stop', 'intel-advertising-restore'])
            code, report, calls, error = self.execute_model([Mock(returncode=0), Mock(returncode=0),
                subprocess.TimeoutExpired(['stop'], 90), Mock(returncode=0)], component='apple-x64')
            self.assertEqual(code, 124)
            self.assertEqual(report['tasks'][-1], {'task': 'intel-advertising-restore', 'exitCode': 0})
            code, report, calls, error = self.execute_model([Mock(returncode=0), Mock(returncode=0), Mock(returncode=0),
                subprocess.TimeoutExpired(['restore'], 150)], component='apple-x64')
            self.assertEqual(code, 124)
            self.assertEqual(report['tasks'][-1], {'task': 'intel-advertising-restore', 'exitCode': 124})

    def test_intel_setup_failure_before_preparation_never_creates_restore_transaction(self):
        original = RuntimeError('synthetic setup error')
        code, report, calls, error = self.execute_model([Mock(returncode=0)], component='apple-x64', tool_error=original)
        self.assertIs(error, original)
        self.assertEqual([row['task'] for row in report['tasks']], ['component-setup', 'gradle-stop'])

    def test_intel_transaction_offline_controls_are_source_routed_and_closed_evidence_labels(self):
        actual = dict(C.commands('source'))
        for name in ('rpc-apple-bonjour-environment-test.py', 'intel-bonjour-advertising-test.py'):
            self.assertEqual(actual[name], [C.sys.executable, '-B', 'scripts/tests/' + name, '-v'])
        evidence_spec = importlib.util.spec_from_file_location('ci_evidence_intel', ROOT / 'scripts/ci_evidence.py')
        evidence = importlib.util.module_from_spec(evidence_spec)
        with patch.object(C.sys, 'path', [str(ROOT / 'scripts'), *C.sys.path]):
            evidence_spec.loader.exec_module(evidence)
        self.assertTrue({'intel-advertising-prepare', 'intel-advertising-restore'} <= evidence.TASK_NAMES)

    def test_original_task_failure_survives_cleanup_failure_and_stop_is_bounded(self):
        code, report, calls, error = self.execute_model([Mock(returncode=7), Mock(returncode=9)])
        self.assertIsNone(error)
        self.assertEqual((code, report['exitCode']), (7, 7))
        self.assertEqual(report['tasks'], [{'task': 'actual-tests', 'exitCode': 7},
                                           {'task': 'gradle-stop', 'exitCode': 9}])
        self.assertEqual(calls[-1].args[0][-1], '--stop')
        self.assertEqual(calls[-1].kwargs['timeout'], 90)

    def test_cleanup_failure_or_timeout_denies_pass_and_preserves_report(self):
        for outcome, expected in ((Mock(returncode=9), 9),
                                  (subprocess.TimeoutExpired(['synthetic-stop'], 90), 124),
                                  (OSError('synthetic unavailable tool'), 125)):
            with self.subTest(expected=expected):
                code, report, calls, error = self.execute_model([Mock(returncode=0), outcome])
                self.assertIsNone(error)
                self.assertEqual((code, report['exitCode']), (expected, expected))
                self.assertEqual(report['tasks'][-1], {'task': 'gradle-stop', 'exitCode': expected})
                self.assertEqual(len(calls), 2)

    def test_setup_failure_still_stops_gradle_and_writes_failure_report(self):
        original = RuntimeError('synthetic setup failure')
        code, report, calls, error = self.execute_model([Mock(returncode=0)], tool_error=original)
        self.assertIs(error, original)
        self.assertIsNone(code)
        self.assertEqual(report['exitCode'], 125)
        self.assertEqual(report['tasks'], [{'task': 'component-setup', 'exitCode': 125},
                                           {'task': 'gradle-stop', 'exitCode': 0}])
        self.assertEqual(len(calls), 1)

    def test_isolated_package_inspection_requires_successful_build_and_stop(self):
        code, report, calls, error = self.execute_model([Mock(returncode=0) for _ in range(4)], component='android')
        self.assertIsNone(error)
        self.assertEqual(code, 0)
        self.assertEqual([row['task'] for row in report['tasks']],
                         ['prepare-android', 'actual-tests', 'gradle-stop', 'inspect-android'])
        self.assertIn('prepare', calls[0].args[0])
        self.assertIn('package', calls[-1].args[0])
        self.assertEqual(calls[-1].args[0][calls[-1].args[0].index('--kind') + 1], 'android')
        code, report, calls, error = self.execute_model([Mock(returncode=0), Mock(returncode=7),
                                                        Mock(returncode=0)], component='desktop-linux')
        self.assertEqual(code, 7)
        self.assertNotIn('inspect-desktop', [row['task'] for row in report['tasks']])
        self.assertEqual(len(calls), 3)

    def test_source_component_does_not_launch_gradle_for_cleanup(self):
        code, report, calls, error = self.execute_model([Mock(returncode=0)], component='source')
        self.assertEqual(code, 0)
        self.assertIsNone(error)
        self.assertEqual(report['tasks'], [{'task': 'actual-tests', 'exitCode': 0}])
        self.assertEqual(len(calls), 1)

class SetupBaselineTests(unittest.TestCase):
    def windows_toolchains(self, component='desktop-windows', *, runner_os='Windows', missing=None,
                           existing=False, broken_jdk=False):
        source = (ROOT / 'scripts/setup-ci-component.sh').read_text()
        begin = source.index('# Windows Gradle must use the two setup-java installations')
        end = source.index('# All Apple/macOS components now run on ubuntu-24.04', begin)
        with tempfile.TemporaryDirectory(prefix='ci JDK paths ') as temporary:
            root = Path(temporary).resolve()
            home = root / 'gradle home'
            home.mkdir()
            properties = home / 'gradle.properties'
            original = b'original configuration must not be overwritten\n'
            if existing:
                properties.write_bytes(original)
            for version in (17, 21):
                java = root / f'Java {version}' / 'bin'
                java.mkdir(parents=True)
                for name in ('java.exe', 'javac.exe'):
                    executable = java / name
                    executable.write_bytes(b'synthetic; never execute this fixture')
                    executable.chmod(0o700)
            if broken_jdk:
                (root / 'Java 21/bin/javac.exe').unlink()
            environment = {'PATH': C.os.environ['PATH'], 'component': component, 'RUNNER_OS': runner_os,
                           'GRADLE_USER_HOME': str(home), 'JAVA_HOME_17_X64': str(root / 'Java 17'),
                           'JAVA_HOME_21_X64': str(root / 'Java 21')}
            if missing:
                environment.pop(missing)
            # Exercise the actual shell branch. Only Windows-to-POSIX conversion is synthetic;
            # the whitespace paths, files, missing tool inputs and no-overwrite behavior are real.
            fake = 'cygpath() { [[ $# == 2 && "$1" == -u ]] || return 91; printf "%s\\n" "$2"; }\n'
            result = subprocess.run(['bash', '-euo', 'pipefail', '-c', fake + source[begin:end]],
                                    cwd=ROOT, env=environment, capture_output=True, timeout=10)
            return result.returncode, properties.read_bytes() if properties.exists() else None

    def test_windows_gradle_uses_only_explicit_setup_java_toolchains(self):
        expected = (b'org.gradle.java.installations.fromEnv=JAVA_HOME_17_X64,JAVA_HOME_21_X64\n'
                    b'org.gradle.java.installations.auto-detect=false\n'
                    b'org.gradle.java.installations.auto-download=false\n')
        for component in ('jvm-windows', 'desktop-windows'):
            with self.subTest(component=component):
                self.assertEqual(self.windows_toolchains(component), (0, expected))

    def test_windows_gradle_refuses_missing_tools_or_existing_configuration(self):
        for missing in ('GRADLE_USER_HOME', 'JAVA_HOME_17_X64', 'JAVA_HOME_21_X64'):
            with self.subTest(missing=missing):
                code, output = self.windows_toolchains(missing=missing)
                self.assertNotEqual(code, 0)
                self.assertIsNone(output)
        code, output = self.windows_toolchains(broken_jdk=True)
        self.assertNotEqual(code, 0)
        self.assertIsNone(output)
        code, output = self.windows_toolchains(existing=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(output, b'original configuration must not be overwritten\n')

    def test_windows_gradle_configuration_does_not_change_other_components(self):
        for component, runner in (('desktop-macos', 'macOS'), ('jvm-linux', 'Linux'),
                                  ('source', 'Windows'), ('desktop-windows', 'Linux')):
            with self.subTest(component=component, runner=runner):
                self.assertEqual(self.windows_toolchains(component, runner_os=runner,
                                                        missing='JAVA_HOME_21_X64'), (0, None))

    def test_windows_supplier_download_exports_only_after_checksum_success(self):
        source = (ROOT / 'scripts/setup-ci-component.sh').read_text()
        begin = source.index('if [[ "$component" == desktop-windows ]]; then')
        end = source.index('# Hosted images differ;', begin)
        block = source[begin:end]
        pin = dict(line.split('=', 1) for line in (ROOT / 'samples/p2p-sample-rpc/native/'
                   'windows-loader-jdk21/runtime-supplier.properties').read_text().splitlines())
        fake = r'''
curl() {
    printf 'curl\n' >> "$CALLS"
    [[ $# == 12 && "$1" == --fail && "$2" == --location && "$3" == --proto && "$4" == '=https' &&
       "$5" == --tlsv1.2 && "$6" == --connect-timeout && "$7" == 15 && "$8" == --max-time &&
       "$9" == 600 && "${10}" == --output && "${11}" == "$RUNNER_TEMP/p2pkit-windows-runtime-supplier.zip" &&
       "${12}" == "$EXPECTED_URL" ]] || return 91
    [[ "$CASE" != curl-fails ]] || return 22
    printf 'synthetic archive bytes\n' > "${11}"
}
sha256sum() {
    printf 'checksum\n' >> "$CALLS"
    local line
    IFS= read -r line
    [[ $# == 1 && "$1" == --check && "$line" == "$EXPECTED_SHA  $RUNNER_TEMP/p2pkit-windows-runtime-supplier.zip" ]] || return 92
    [[ "$CASE" != checksum-fails ]]
}
cygpath() {
    printf 'cygpath\n' >> "$CALLS"
    [[ $# == 2 && "$1" == -w && "$2" == "$RUNNER_TEMP/p2pkit-windows-runtime-supplier.zip" ]] || return 93
    printf '%s\n' 'C:\synthetic\p2pkit-windows-runtime-supplier.zip'
}
'''
        for case, expected_calls in (('curl-fails', ['curl']), ('checksum-fails', ['curl', 'checksum']),
                                     ('success', ['curl', 'checksum', 'cygpath']), ('existing', [])):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix='jdk supplier model-') as temporary:
                root = Path(temporary).resolve()
                output, calls = root / 'github-env', root / 'calls'
                if case == 'existing':
                    (root / 'p2pkit-windows-runtime-supplier.zip').write_bytes(b'original retained archive')
                environment = {'PATH': C.os.environ['PATH'], 'component': 'desktop-windows',
                               'RUNNER_TEMP': str(root), 'GITHUB_ENV': str(output), 'CALLS': str(calls),
                               'CASE': case, 'EXPECTED_SHA': pin['sha256'], 'EXPECTED_URL': pin['url']}
                result = subprocess.run(['bash', '-euo', 'pipefail', '-c', fake + block], cwd=ROOT,
                                        env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
                self.assertEqual(result.returncode == 0, case == 'success')
                self.assertEqual(calls.read_text().splitlines() if calls.exists() else [], expected_calls)
                self.assertEqual(output.read_text() if output.exists() else '',
                                 'P2PKIT_RPC_WINDOWS_JDK21_ARCHIVE=C:\\synthetic\\p2pkit-windows-runtime-supplier.zip\n'
                                 if case == 'success' else '')
                if case == 'existing':
                    self.assertEqual((root / 'p2pkit-windows-runtime-supplier.zip').read_bytes(),
                                     b'original retained archive')

    def test_setup_has_no_macos_intel_runner_gate(self):
        source = (ROOT / 'scripts/setup-ci-component.sh').read_text()
        self.assertNotIn('[[ "${RUNNER_OS:-}" == macOS && "${RUNNER_ARCH:-}" == X64 ]]', source)

    def test_transient_429_retries_bounded_and_succeeds(self):
        with tempfile.TemporaryDirectory(prefix='ci-component-429-') as temp:
            root = Path(temp)
            marker = root / 'attempts.txt'
            script = root / 'fake_gradlew.py'
            script.write_text(
                'import pathlib, sys\n'
                f'm = pathlib.Path({str(marker)!r})\n'
                'n = int(m.read_text()) + 1 if m.exists() else 1\n'
                'm.write_text(str(n))\n'
                'if n == 1:\n'
                '    sys.stderr.write("Could not GET https://repo.maven.apache.org/...: status code 429 Too Many Requests\\n")\n'
                '    sys.exit(1)\n'
                'sys.exit(0)\n'
            )
            with patch.object(C, 'ROOT', root), \
                    patch.object(C, 'record_tools'), \
                    patch.object(C, 'commands', return_value=[('actual-tests', [C.sys.executable, str(script)])]), \
                    patch.object(C.time, 'sleep') as slept, \
                    patch.dict(C.os.environ, {'RUNNER_TEMP': temp}):
                code = C.execute('source')
            self.assertEqual(code, 0)
            self.assertEqual(marker.read_text(), '2')
            slept.assert_called_once_with(15)


class SecurityInputTests(unittest.TestCase):
    def arguments(self, root):
        # Execute the actual argument-selection loop only: no tool installation,
        # scanner, network, vulnerability exception or private evidence access.
        source = (ROOT / 'scripts/setup-ci-component.sh').read_text()
        begin = source.index("    git ls-files '*gradle.lockfile' | while IFS= read -r path; do")
        end = source.index('\n    done', begin) + len('\n    done')
        result = subprocess.run(['bash', '-euo', 'pipefail', '-c', source[begin:end]],
                                cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=10, check=True)
        self.assertEqual(result.stderr, b'')
        return result.stdout.decode().splitlines()

    def test_actual_security_inputs_equal_maintained_nonempty_lock_roster(self):
        expected = [line.strip() for line in (ROOT / '.github/workflows/osv-scanner.yml').read_text().splitlines()
                    if line.strip().startswith('--lockfile=')]
        actual = self.arguments(ROOT)
        self.assertEqual(sorted(actual), sorted(expected))
        self.assertEqual(len(actual), len(set(actual)))
        self.assertIn('--lockfile=./gradle.lockfile', actual)
        self.assertIn('org.jetbrains.kotlin:kotlin-native-prebuilt:2.4.20=kotlinNativeHostArchives',
                      (ROOT / 'gradle.lockfile').read_text().splitlines())
        self.assertNotIn('--lockfile=./settings-gradle.lockfile', actual)

    def test_empty_roots_excluded_and_nonstandard_gradle_names_typed(self):
        with tempfile.TemporaryDirectory(prefix='ci-security-lock-model-') as temporary:
            root = Path(temporary)
            files = {'gradle.lockfile': '# empty root\nempty=runtimeClasspath\n',
                     'settings-gradle.lockfile': 'org.example:plugin:1=classpath\n',
                     'buildscript-gradle.lockfile': 'org.example:build:1=classpath\n',
                     'library/gradle.lockfile': 'org.example:library:1=runtimeClasspath\n',
                     'empty/gradle.lockfile': '# only comments\n',
                     'not-a-lock.txt': 'org.example:ignored:1=classpath\n'}
            for name, body in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body)
            for argv in (['git', 'init', '--quiet'], ['git', 'add', '.']):
                subprocess.run(argv, cwd=root, check=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=10)
            self.assertEqual(self.arguments(root), [
                '--lockfile=gradle.lockfile:./buildscript-gradle.lockfile',
                '--lockfile=./library/gradle.lockfile',
                '--lockfile=gradle.lockfile:./settings-gradle.lockfile'])


class AndroidAbiNamespaceTests(unittest.TestCase):
    BASELINES = ('p2p-core', 'p2p-transport-lan', 'p2p-rpc', 'p2p-network-provisioning-android')

    def test_both_android_dumper_views_have_separate_nonempty_baselines(self):
        for module in self.BASELINES:
            with self.subTest(module=module):
                paths = [ROOT / f'library/{module}/api/{namespace}/{module}.api'
                         for namespace in ('android', 'android-bcv')]
                for path in paths:
                    self.assertTrue(path.is_file(), str(path.relative_to(ROOT)))
                    self.assertFalse(path.is_symlink())
                    self.assertIn(b'public ', path.read_bytes())
                self.assertFalse(paths[0].samefile(paths[1]))

    def fixture(self, root):
        paths = ['build.gradle.kts', 'scripts/run-release-gate.sh',
                 'scripts/tests/check-kotlin-toolchain-policy-test.sh', 'scripts/check-modular-ci-policy.rb',
                 'scripts/ci_component.py']
        paths += [str(p.relative_to(ROOT)) for p in (ROOT / '.github/workflows').glob('*.yml')]
        for module in self.BASELINES:
            paths += [f'library/{module}/build.gradle.kts', f'library/{module}/api/android-bcv/{module}.api']
        for relative in paths:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / relative).read_bytes())

    def check(self, root):
        return subprocess.run(['bash', str(ROOT / 'scripts/check-android-abi-guard.sh'),
                               '--root', str(root), '--static-only'], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)

    def test_custom_baselines_and_all_eight_comparisons_are_retained(self):
        argv = dict(C.commands('compatibility'))['api-abi']
        for module in self.BASELINES:
            path = ROOT / f'library/{module}/api/android-bcv/{module}.api'
            self.assertTrue(path.is_file(), str(path.relative_to(ROOT)))
            for task in ('checkKotlinAbi', 'checkAndroidAbi'):
                self.assertEqual(argv.count(f':{module}:{task}'), 1)
        self.assertNotIn('-x', argv)
        self.assertEqual(dict(C.commands('compatibility'))['abi-graph'],
                         ['bash', 'scripts/check-android-abi-guard.sh'])

    def test_actual_static_guard_accepts_separate_custom_namespace(self):
        with tempfile.TemporaryDirectory(prefix='android-abi-namespace-') as temporary:
            root = Path(temporary)
            self.fixture(root)
            result = self.check(root)
            self.assertEqual(result.returncode, 0, result.stdout.decode())

    def test_comparison_constant_and_update_cannot_reuse_builtin_namespace(self):
        lines = (
            '        projectApiFile.set(layout.projectDirectory.file("api/android-bcv/${project.name}.api"))',
            '        apiBaseline.set(layout.projectDirectory.file("api/android-bcv/${project.name}.api"))',
            '        into(layout.projectDirectory.dir("api/android-bcv"))',
        )
        with tempfile.TemporaryDirectory(prefix='android-abi-namespace-') as temporary:
            root = Path(temporary)
            self.fixture(root)
            path = root / 'build.gradle.kts'
            original = path.read_text()
            for line in lines:
                self.assertEqual(original.count(line), 1)
                for replacement in (line.replace('android-bcv', 'android'), line + '\n' + line, ''):
                    with self.subTest(line=line, replacement=replacement):
                        path.write_text(original.replace(line, replacement))
                        result = self.check(root)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(b'custom Android ABI namespace', result.stdout)

    def test_missing_custom_baseline_is_not_replaced_by_builtin_file(self):
        with tempfile.TemporaryDirectory(prefix='android-abi-namespace-') as temporary:
            root = Path(temporary)
            self.fixture(root)
            for module in self.BASELINES:
                with self.subTest(module=module):
                    path = root / f'library/{module}/api/android-bcv/{module}.api'
                    raw = path.read_bytes()
                    builtin = root / f'library/{module}/api/android/{module}.api'
                    builtin.parent.mkdir(parents=True)
                    builtin.write_bytes(raw)
                    path.unlink()
                    result = self.check(root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b'Android ABI policy input is missing:', result.stdout)
                    path.write_bytes(raw)

    def test_legacy_constructor_and_constant_remain_bound_to_original_owners(self):
        members = (
            ('public abstract class dev/p2pkit/core/P2pError : java/lang/Exception {',
             '\tpublic synthetic fun <init> (Ljava/lang/String;Ljava/lang/Throwable;ILkotlin/jvm/internal/DefaultConstructorMarker;)V'),
            ('public final class dev/p2pkit/core/provisioning/UnsupportedNetworkProvisioningManager : dev/p2pkit/core/provisioning/NetworkProvisioningManager {',
             '\tpublic static final field NOT_IN_V01 Ljava/lang/String;'),
        )
        with tempfile.TemporaryDirectory(prefix='android-abi-namespace-') as temporary:
            root = Path(temporary)
            self.fixture(root)
            path = root / 'library/p2p-core/api/android-bcv/p2p-core.api'
            original = path.read_text()
            for owner, member in members:
                with self.subTest(member=member):
                    start = original.index(owner + '\n')
                    end = original.index('\n}', start) + 2
                    block = original[start:end]
                    self.assertEqual(block.count(member), 1)
                    # A same-shaped member on another class must not hide loss.
                    path.write_text(original[:start] + block.replace(member + '\n', '') + original[end:] +
                                    '\npublic final class synthetic/Decoy {\n' + member + '\n}\n')
                    result = self.check(root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b'custom Android ABI baseline lost retained binary symbol', result.stdout)


class TerminalDiagnosticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('modular_terminal_test', ROOT / 'scripts/run-ci-terminal-component.py')
        cls.T = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.T)

    def environment(self):
        return dict(PATH='/usr/bin:/bin', GITHUB_WORKSPACE=str(ROOT), GITHUB_SHA='a' * 40,
            GITHUB_WORKFLOW_SHA='a' * 40, GITHUB_WORKFLOW_REF='p2pKit/P2pKit/.github/workflows/ci.yml@refs/heads/test',
            GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_REPOSITORY='p2pKit/P2pKit', GITHUB_ACTIONS='true',
            RUNNER_ENVIRONMENT='github-hosted', RUNNER_OS='macOS', RUNNER_ARCH='X64',
            RUNNER_TRACKING_ID='github_123-test', RUNNER_TEMP='/tmp')

    def test_terminal_route_is_only_explicit_diagnostic_and_preserves_exact_command(self):
        T = self.T
        env = self.environment()
        argv = T.command(env)
        python = str(Path(T.sys.executable).resolve())
        self.assertEqual(argv, [python, '-B', str(ROOT / 'scripts/ci_evidence.py'), '--component', 'jmdns-diagnostic',
            '--timeout-seconds', '1800', '--source-root', str(ROOT), '--output-dir', '/tmp/ci-evidence-jmdns-diagnostic',
            '--report-glob', '**/build/test-results/**/*.xml', '--report-glob', 'build/reports/**/*', '--',
            python, '-B', str(ROOT / 'scripts/ci_component.py'), 'jmdns-diagnostic'])
        workflow = (ROOT / '.github/workflows/ci-component.yml').read_text()
        self.assertIn('python3 -B scripts/ci_evidence.py', workflow)
        self.assertNotIn('python3 -B scripts/run-ci-terminal-component.py', workflow)
        self.assertNotIn('jmdns-diagnostic', C.COMPONENTS)
        self.assertEqual(C.matrix('jmdns-diagnostic')['include'][0]['job_minutes'], 40)
        self.assertEqual(len(C.matrix('all')['include']), 14)
        self.assertEqual(C.commands('jmdns-diagnostic')[1][1][-3:],
            [':p2p-transport-lan:jvmTest', '--tests', 'dev.p2pkit.transport.lan.JmdnsCloseLifecycleTest'])
        self.assertEqual(C.commands('apple-arm64')[0][1][-1], 'ios-arm64')
        self.assertEqual(C.commands('apple-x64')[0][1][-1], 'ios-x64')

    def test_terminal_environment_admission_and_nonsecret_allowlist(self):
        T = self.T
        with patch.object(T.platform, 'system', return_value='Darwin'), patch.object(T.platform, 'machine', return_value='x86_64'):
            T.environment_admit(self.environment())
            for key, value in [('RUNNER_TRACKING_ID', ''), ('RUNNER_TRACKING_ID', 'bad tracking'),
                ('GITHUB_EVENT_NAME', 'pull_request'), ('GITHUB_SHA', 'b' * 40), ('RUNNER_ARCH', 'ARM64'),
                ('GITHUB_WORKFLOW_REF', 'p2pKit/P2pKit/.github/workflows/publish-maven-central.yml@refs/tags/v1'),
                ('P2PKIT_AUDIT_OWNERSHIP_CHAIN', 'existing-domain')]:
                with self.subTest(key=key, value=value), self.assertRaises(T.ContextFailure):
                    T.environment_admit({**self.environment(), key: value})
        self.assertTrue({'RUNNER_TRACKING_ID', 'JAVA_HOME', 'JAVA_HOME_21_X64', 'GRADLE_USER_HOME',
                         'CI_EVIDENCE_RECIPIENT_FINGERPRINT'} <= T.ENVIRONMENT)
        self.assertTrue({'GITHUB_TOKEN', 'GH_TOKEN', 'CENTRAL_TOKEN_PASSWORD', 'SIGNING_KEY',
                         'JAVA_TOOL_OPTIONS', 'P2PKIT_AUDIT_OWNERSHIP_CHAIN'}.isdisjoint(T.ENVIRONMENT))

    def test_terminal_config_rejects_credentials_source_and_environment_mutation(self):
        T = self.T
        with tempfile.TemporaryDirectory(prefix='terminal-config-') as tmp:
            temp = Path(tmp).resolve()
            directory = temp / 'ci-terminal-case'
            directory.mkdir(mode=0o700)
            env = {**self.environment(), 'RUNNER_TEMP': str(temp)}
            config = dict(uid=501, gid=20, groups=[20, 80], source={'commit': 'a' * 40, 'tree': 'b' * 40}, environment=env, component=T.COMPONENT)
            with patch.object(T, 'environment_admit'), patch.object(T.private, 'private_parent'), \
                 patch.object(T.os, 'getuid', return_value=501), patch.object(T.os, 'geteuid', return_value=501), \
                 patch.object(T.os, 'getgid', return_value=20), patch.object(T.os, 'getegid', return_value=20), \
                 patch.object(T.os, 'getgroups', return_value=[80, 20]), \
                 patch.dict(T.os.environ, {'RUNNER_TRACKING_ID': env['RUNNER_TRACKING_ID']}):
                T.validate_config(config, directory)
                for key, value in [('uid', 0), ('groups', [20]), ('source', {'commit': 'c' * 40, 'tree': 'b' * 40}),
                    ('environment', {**env, 'GITHUB_TOKEN': 'PRIVATE'}),
                    ('environment', {**env, 'RUNNER_TRACKING_ID': 'different'})]:
                    with self.subTest(key=key), self.assertRaises(T.ContextFailure):
                        T.validate_config({**config, key: value}, directory)
                with self.assertRaises(T.ContextFailure):
                    T.validate_config(config, temp / 'wrong-directory')

    def test_terminal_original_evidence_exit_and_cancel_are_not_conflated(self):
        T = self.T
        with tempfile.TemporaryDirectory(prefix='terminal-wait-') as tmp, patch.object(T.time, 'sleep'):
            directory = Path(tmp)
            for code in (0, 1):
                process = Mock()
                process.poll.return_value = code
                self.assertEqual(T.wait_evidence(process, directory, threading.Event(), T.time.monotonic() + 30), code)
                process.send_signal.assert_not_called()
            process = Mock()
            process.poll.side_effect = [None, 0]
            cancelled = threading.Event()
            cancelled.set()
            with self.assertRaisesRegex(T.ContextFailure, '^CANCELLED$'):
                T.wait_evidence(process, directory, cancelled, T.time.monotonic() + 30)
            process.send_signal.assert_called_once_with(signal.SIGTERM)
            process.kill.assert_not_called()
            process = Mock()
            process.poll.return_value = None
            with patch.object(T.time, 'monotonic', side_effect=[10, 71]), \
                 self.assertRaisesRegex(T.ContextFailure, '^CHILD_RETIREMENT_UNKNOWN$'):
                T.wait_evidence(process, directory, threading.Event(), 5)
            process.send_signal.assert_called_once_with(signal.SIGTERM)
            process.kill.assert_not_called()

    def test_terminal_controller_cancellation_keeps_native_finalizer_authority(self):
        T = self.T
        with tempfile.TemporaryDirectory(prefix='terminal-controller-') as tmp, patch.object(T.time, 'sleep'):
            directory = Path(tmp)
            process = Mock(returncode=125)
            process.poll.side_effect = [None, 125]
            cancelled = threading.Event()
            cancelled.set()
            self.assertEqual(T.wait_controller(process, directory, cancelled, T.time.monotonic() + 30), 125)
            self.assertEqual((directory / 'cancel').read_bytes(), b'cancel\n')
            process.send_signal.assert_not_called()
            process.kill.assert_not_called()
            process = Mock(returncode=0)
            process.poll.return_value = 0
            with patch.object(T.time, 'monotonic', return_value=20), \
                 self.assertRaisesRegex(T.ContextFailure, '^CONTROLLER_RETIREMENT_UNKNOWN$'):
                T.wait_controller(process, directory, threading.Event(), 10)

    def test_terminal_native_lease_and_complete_result_cannot_be_replaced_by_inner_pass(self):
        T = self.T
        source = {'commit': 'a' * 40, 'tree': 'b' * 40}
        app = dict(schema=3, executionMode=T.bounds(T.COMPONENT)['mode'], stage='FINALIZED', exitCode=0, failureCheck='NONE',
            openErrorDomain='NONE', openErrorCode=0, **dict.fromkeys(T.terminal.APPLICATION_FLAGS, True))
        admission = dict(source=source, ancestry=dict(method=T.terminal.ANCESTRY_METHOD, depth=3,
            systemLoginAncestors=1, restrictedCombinedDenials=1))
        T.validate_result(app, admission, dict(source=source, exitCode=0), source, 0)
        for key in T.terminal.APPLICATION_FLAGS:
            with self.subTest(flag=key), self.assertRaises(T.ContextFailure):
                T.validate_result({**app, key: False}, admission, dict(source=source, exitCode=0), source, 0)
        for key, value in [('exitCode', False), ('stage', 'QUIT'), ('failureCheck', 'SHELL_RETIREMENT'),
                           ('executionMode', 'qualification')]:
            with self.subTest(key=key), self.assertRaises(T.ContextFailure):
                T.validate_result({**app, key: value}, admission, dict(source=source, exitCode=0), source, 0)
        with self.assertRaises(T.ContextFailure):
            T.validate_result(app, admission, dict(source={'commit': 'c' * 40, 'tree': 'b' * 40}, exitCode=0), source, 0)
        native = (ROOT / 'scripts/diagnostics/apple-terminal-context.m').read_text()
        self.assertIn('@{@"modular-jmdns":@1800, @"modular-shared":@7200,\n            @"modular-consumers":@7200, @"modular-published-consumers":@7200,\n            @"modular-pom-consumers":@3600,\n            @"modular-dependency-generate":@10800, @"modular-release-consumers":@7200,\n            @"modular-apple-swift-jvm-transfer":@16200}[executionMode]', native)
        self.assertIn('if (!modularCommand) return 125;', native)
        self.assertIn('childBound = @(modularCommand.doubleValue + 240);', native)
        self.assertIn('![expectedMode isEqualToString:executionMode]', native)
        self.assertIn('config[@"environment"][@"RUNNER_TRACKING_ID"] isEqual:tracking', native)
        self.assertIn('@"RUNNER_TRACKING_ID":tracking', native)
        self.assertIn('outcome = finalizeApplication(', native)
        self.assertNotIn('forceTerminate', native)
        self.assertNotIn('kill(', native)
        raw = (ROOT / 'scripts/run-ci-terminal-component.py').read_text()
        self.assertNotIn('with-darwin-audit-session.py', raw)
        self.assertNotIn('run-rpc-qualification.py', raw)
        self.assertIn('private.source_snapshot() == source', raw)

    def test_terminal_child_source_change_and_early_cancel_remain_failure(self):
        T = self.T
        source = {'commit': 'a' * 40, 'tree': 'b' * 40}
        for cancelled, changed in ((True, False), (False, True), (False, False)):
            with self.subTest(cancelled=cancelled, changed=changed), \
                 tempfile.TemporaryDirectory(prefix='terminal-child-') as tmp, ExitStack() as stack:
                directory = Path(tmp)
                if cancelled:
                    (directory / 'cancel').write_bytes(b'cancel\n')
                config = dict(source=source, environment=self.environment(), component=T.COMPONENT)
                stack.enter_context(patch.object(T.private, 'read_json', return_value=config))
                stack.enter_context(patch.object(T, 'validate_config'))
                stack.enter_context(patch.object(T.private, 'source_snapshot', side_effect=[source,
                    {'commit': 'c' * 40, 'tree': 'b' * 40} if changed else source]))
                stack.enter_context(patch.object(T.terminal, 'terminal_ancestor', return_value={}))
                stack.enter_context(patch.object(T.pwd, 'getpwuid', return_value=Mock(pw_dir='/nonsecret', pw_name='synthetic')))
                writes = stack.enter_context(patch.object(T.private, 'write_json'))
                popen = stack.enter_context(patch.object(T.subprocess, 'Popen'))
                popen.return_value.poll.return_value = 0
                stack.enter_context(patch.object(T, 'wait_evidence', return_value=0))
                if cancelled or changed:
                    with self.assertRaisesRegex(T.ContextFailure, '^' + ('CANCELLED' if cancelled else 'SOURCE_CHANGED') + '$'):
                        T.child(directory / 'config.json')
                    writes.assert_called_with(directory / 'child-result.json', dict(source=source, exitCode=125))
                else:
                    self.assertEqual(T.child(directory / 'config.json'), 0)
                    writes.assert_called_with(directory / 'child-result.json', dict(source=source, exitCode=0))
                if cancelled:
                    popen.assert_not_called()

    def test_terminal_outer_source_or_cancel_failure_cannot_be_inner_success(self):
        T = self.T
        source = {'commit': 'a' * 40, 'tree': 'b' * 40}
        for failure in ('source', 'cancel-after-child', 'cancel-before-spawn'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory(prefix='terminal-parent-') as tmp, ExitStack() as stack:
                env = {**self.environment(), 'RUNNER_TEMP': str(Path(tmp).resolve())}
                stack.enter_context(patch.dict(T.os.environ, env, clear=True))
                stack.enter_context(patch.object(T, 'environment_admit'))
                stack.enter_context(patch.object(T, 'validate_config'))
                stack.enter_context(patch.object(T.private, 'source_snapshot', side_effect=[source,
                    {'commit': 'c' * 40, 'tree': 'b' * 40} if failure == 'source' else source]))
                stack.enter_context(patch.object(T.private, 'read_json', return_value={}))
                stack.enter_context(patch.object(T, 'validate_result'))
                popen = stack.enter_context(patch.object(T.subprocess, 'Popen'))
                popen.return_value.poll.return_value = 0
                def compile_result(*args, **kwargs):
                    self.assertEqual(kwargs['timeout'], 90)
                    if failure == 'cancel-before-spawn':
                        kwargs['cancelled'].__self__.set()
                    return dict(code='PASS', cleanupKnown=True, capturesClosed=True)
                stack.enter_context(patch.object(T.evidence, 'run_command', side_effect=compile_result))
                def wait(process, directory, cancelled, deadline):
                    if failure == 'cancel-after-child':
                        cancelled.set()
                    return 0
                stack.enter_context(patch.object(T, 'wait_controller', side_effect=wait))
                with self.assertRaisesRegex(T.ContextFailure, '^' + ('SOURCE_CHANGED' if failure == 'source' else 'CANCELLED') + '$'):
                    T.run()
                if failure == 'cancel-before-spawn':
                    popen.assert_not_called()
                else:
                    popen.assert_called_once()

    def test_terminal_source_snapshot_ignores_generated_reports_not_tracked_edits(self):
        T = self.T
        with tempfile.TemporaryDirectory(prefix='terminal-source-') as tmp:
            root = Path(tmp).resolve()
            environment = {'PATH': os.environ['PATH'], 'HOME': str(root), 'GIT_CONFIG_NOSYSTEM': '1',
                           'GIT_AUTHOR_NAME': 'Synthetic', 'GIT_AUTHOR_EMAIL': 'synthetic@example.invalid',
                           'GIT_COMMITTER_NAME': 'Synthetic', 'GIT_COMMITTER_EMAIL': 'synthetic@example.invalid'}
            def git(*args):
                subprocess.run(['/usr/bin/git', *args], cwd=root, env=environment, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            git('init', '-q')
            (root / '.gitignore').write_text('build/\n')
            (root / 'source.txt').write_text('original\n')
            git('add', '.gitignore', 'source.txt')
            git('-c', 'commit.gpgsign=false', 'commit', '-qm', 'synthetic')
            with patch.object(T.private, 'ROOT', root), patch.object(T.private.os, 'getuid', return_value=501), \
                 patch.object(T.private.os, 'geteuid', return_value=501):
                source = T.private.source_snapshot()
                (root / 'build/reports').mkdir(parents=True)
                (root / 'build/reports/synthetic.xml').write_text('<synthetic/>')
                self.assertEqual(T.private.source_snapshot(), source)
                (root / 'source.txt').write_text('changed\n')
                with self.assertRaisesRegex(T.private.ContextFailure, 'Immutable clean source required'):
                    T.private.source_snapshot()

    def test_terminal_deadlines_and_native_tracking_failure_are_fail_closed(self):
        T = self.T
        for component in T.PROFILES.keys() - {'dependency-generate', 'release-consumers', T.APPLE_COMPONENT}:
            budget = T.bounds(component)
            route = C.matrix(component)['include'][0]
            self.assertEqual(budget['command'], route['minutes'] * 60)
            self.assertLess(budget['command'], budget['child'])
            self.assertLess(budget['child'], budget['native'])
            self.assertLess(budget['native'] + 30, budget['controller'])
            self.assertLess(budget['controller'], budget['wrapper'])
            self.assertLess(budget['wrapper'], route['job_minutes'] * 60)
        self.assertEqual(T.bounds('jmdns-diagnostic'),
            dict(mode='modular-jmdns', command=1800, child=1980, native=2040, controller=2100, wrapper=2250))
        self.assertEqual(T.bounds('macos-shared'),
            dict(mode='modular-shared', command=7200, child=7380, native=7440, controller=7500, wrapper=7650))
        source = {'commit': 'a' * 40, 'tree': 'b' * 40}
        app = dict(schema=3, executionMode=T.bounds(T.COMPONENT)['mode'], stage='OPEN', exitCode=125, failureCheck='RUNNER_TRACKING',
            openErrorDomain='NONE', openErrorCode=0, **dict.fromkeys(T.terminal.APPLICATION_FLAGS, False))
        with self.assertRaisesRegex(T.ContextFailure, '^APPLICATION_FINALIZATION$'):
            T.validate_result(app, {}, dict(source=source, exitCode=0), source, 0)

    def test_terminal_shared_fixed_profile_has_original_full_shared_command_not_a_test_subset(self):
        T = self.T
        self.assertEqual(set(T.PROFILES), {'jmdns-diagnostic', 'macos-shared', 'consumers', 'published-consumers-diagnostic', 'consumers-pom-diagnostic', 'dependency-generate', 'release-consumers', T.APPLE_COMPONENT})
        argv = T.command(self.environment(), 'macos-shared')
        self.assertEqual(argv[argv.index('--component') + 1], 'macos-shared')
        self.assertEqual(argv[argv.index('--timeout-seconds') + 1], '7200')
        self.assertEqual(argv[argv.index('--output-dir') + 1], '/tmp/ci-evidence-macos-shared')
        self.assertEqual(argv[-2:], [str(ROOT / 'scripts/ci_component.py'), 'macos-shared'])
        self.assertEqual(C.commands('macos-shared')[0][0], 'shared-platform-tests')
        for component in ('dependency-update', 'compatibility', 'apple-arm64', 'apple-x64', '', 'macos-shared --skip'):
            with self.subTest(component=component), self.assertRaisesRegex(T.ContextFailure, '^COMPONENT$'):
                T.command(self.environment(), component)

    def test_terminal_shared_accepts_existing_ci_events_but_not_foreign_workflow_or_diagnostic_pr(self):
        T = self.T
        with patch.object(T.platform, 'system', return_value='Darwin'), patch.object(T.platform, 'machine', return_value='x86_64'):
            for event in ('workflow_dispatch', 'push', 'pull_request', 'schedule'):
                env = {**self.environment(), 'GITHUB_EVENT_NAME': event}
                T.environment_admit(env, 'macos-shared')
                if event != 'workflow_dispatch':
                    with self.assertRaisesRegex(T.ContextFailure, '^HOST_CONTEXT$'):
                        T.environment_admit(env, 'jmdns-diagnostic')
            for changes in ({'GITHUB_EVENT_NAME': 'workflow_run'}, {'GITHUB_WORKFLOW_SHA': 'b' * 40},
                {'GITHUB_WORKFLOW_REF': 'p2pKit/P2pKit/.github/workflows/publish-maven-central.yml@refs/tags/v1'}):
                with self.subTest(changes=changes), self.assertRaisesRegex(T.ContextFailure, '^HOST_CONTEXT$'):
                    T.environment_admit({**self.environment(), **changes}, 'macos-shared')
        source = {'commit': 'a' * 40, 'tree': 'b' * 40}
        app = dict(schema=3, executionMode='modular-shared', stage='FINALIZED', exitCode=0, failureCheck='NONE',
            openErrorDomain='NONE', openErrorCode=0, **dict.fromkeys(T.terminal.APPLICATION_FLAGS, True))
        admission = dict(source=source, ancestry=dict(method=T.terminal.ANCESTRY_METHOD, depth=3,
            systemLoginAncestors=1, restrictedCombinedDenials=1))
        T.validate_result(app, admission, dict(source=source, exitCode=0), source, 0, 'macos-shared')
        with self.assertRaisesRegex(T.ContextFailure, '^APPLICATION_FINALIZATION$'):
            T.validate_result(app, admission, dict(source=source, exitCode=0), source, 0, 'jmdns-diagnostic')

    def test_terminal_consumers_preserve_full_driver_and_bind_native_modes(self):
        T = self.T
        native = (ROOT / 'scripts/diagnostics/apple-terminal-context.m').read_text()
        source = {'commit': 'a' * 40, 'tree': 'b' * 40}
        admission = dict(source=source, ancestry=dict(method=T.terminal.ANCESTRY_METHOD, depth=3,
            systemLoginAncestors=1, restrictedCombinedDenials=1))
        for component, mode, seconds in (('consumers', 'modular-consumers', 7200),
                ('published-consumers-diagnostic', 'modular-published-consumers', 7200),
                ('consumers-pom-diagnostic', 'modular-pom-consumers', 3600)):
            argv = T.command(self.environment(), component)
            self.assertEqual(argv[argv.index('--component') + 1], component)
            self.assertEqual(argv[argv.index('--timeout-seconds') + 1], str(seconds))
            self.assertEqual(argv[argv.index('--output-dir') + 1], '/tmp/ci-evidence-' + component)
            self.assertEqual(argv[-2:], [str(ROOT / 'scripts/ci_component.py'), component])
            self.assertEqual(T.bounds(component),
                dict(mode=mode, command=seconds, child=seconds + 180, native=seconds + 240,
                     controller=seconds + 300, wrapper=seconds + 450))
            self.assertIn('@"' + component + '":@"' + mode + '"', native)
            self.assertIn('@"' + mode + '":@' + str(seconds), native)
            app = dict(schema=3, executionMode=mode, stage='FINALIZED', exitCode=0, failureCheck='NONE',
                openErrorDomain='NONE', openErrorCode=0, **dict.fromkeys(T.terminal.APPLICATION_FLAGS, True))
            T.validate_result(app, admission, dict(source=source, exitCode=0), source, 0, component)
            for other in T.PROFILES.keys() - {component}:
                with self.subTest(component=component, other=other), self.assertRaisesRegex(T.ContextFailure, '^APPLICATION_FINALIZATION$'):
                    T.validate_result(app, admission, dict(source=source, exitCode=0), source, 0, other)

    def test_terminal_remote_diagnostic_is_dispatch_only_and_passes_no_endpoint_or_secret_override(self):
        T = self.T
        with patch.object(T.platform, 'system', return_value='Darwin'), patch.object(T.platform, 'machine', return_value='x86_64'):
            for event in ('workflow_dispatch', 'push', 'pull_request', 'schedule'):
                env = {**self.environment(), 'GITHUB_EVENT_NAME': event}
                T.environment_admit(env, 'consumers')
                for diagnostic in ('published-consumers-diagnostic', 'consumers-pom-diagnostic'):
                    if event == 'workflow_dispatch':
                        T.environment_admit(env, diagnostic)
                    else:
                        with self.assertRaisesRegex(T.ContextFailure, '^HOST_CONTEXT$'):
                            T.environment_admit(env, diagnostic)
            for component in ('consumers', 'published-consumers-diagnostic', 'consumers-pom-diagnostic'):
                for changes in ({'GITHUB_EVENT_NAME': 'workflow_run'}, {'GITHUB_WORKFLOW_SHA': 'b' * 40},
                    {'GITHUB_WORKFLOW_REF': 'p2pKit/P2pKit/.github/workflows/publish-maven-central.yml@refs/tags/v1'}):
                    with self.subTest(component=component, changes=changes), self.assertRaisesRegex(T.ContextFailure, '^HOST_CONTEXT$'):
                        T.environment_admit({**self.environment(), **changes}, component)
        for key in ('P2PKIT_CONSUMER_REPOSITORY_URL', 'GH_TOKEN', 'GITHUB_TOKEN', 'MAVEN_CENTRAL_USERNAME',
                    'MAVEN_CENTRAL_PASSWORD', 'ORG_GRADLE_PROJECT_signingInMemoryKey'):
            self.assertNotIn(key, T.ENVIRONMENT)

    def test_terminal_remote_child_prebinds_original_home_and_preserves_fresh_private_home(self):
        T = self.T
        source = dict(commit='a' * 40, tree='b' * 40)
        with tempfile.TemporaryDirectory(prefix='terminal-remote-home-') as tmp, ExitStack() as stack:
            directory = Path(tmp).resolve()
            env = self.environment()
            stack.enter_context(patch.object(T.private, 'read_json', return_value=dict(
                source=source, environment=env, component='published-consumers-diagnostic')))
            stack.enter_context(patch.object(T, 'validate_config'))
            stack.enter_context(patch.object(T, 'begin_source', return_value=(source, None)))
            checked = stack.enter_context(patch.object(T, 'finish_source'))
            stack.enter_context(patch.object(T.terminal, 'terminal_ancestor', return_value={}))
            stack.enter_context(patch.object(T.private, 'write_json'))
            stack.enter_context(patch.object(T.pwd, 'getpwuid', return_value=Mock(pw_dir='/PRIVATE_ACCOUNT_HOME', pw_name='synthetic')))
            def launch(argv, **kwargs):
                effective = kwargs['env']
                self.assertEqual(argv, T.command(effective, 'published-consumers-diagnostic'))
                self.assertEqual(effective['HOME'], str(directory / 'home'))
                self.assertEqual(effective['TMPDIR'], str(directory / 'tmp'))
                self.assertEqual(effective['P2PKIT_CONSUMER_WORK_DIR'], str(directory / 'consumer'))
                self.assertEqual(effective['GRADLE_USER_HOME'], str(directory / 'consumer/gradle-home'))
                self.assertFalse((directory / 'consumer').exists())
                for name in ('home', 'tmp'):
                    self.assertEqual((directory / name).stat().st_mode & 0o777, 0o700)
                return Mock(poll=Mock(return_value=0))
            launched = stack.enter_context(patch.object(T.subprocess, 'Popen', side_effect=launch))
            stack.enter_context(patch.object(T, 'wait_evidence', return_value=0))
            self.assertEqual(T.child(directory / 'config.json'), 0)
            launched.assert_called_once()
            checked.assert_called_once()

    def test_terminal_shell_waits_original_child_and_has_no_environment_or_command_override(self):
        T = self.T
        raw = T.command_bytes(Path('/private/synthetic folder')).decode()
        self.assertIn('run-ci-terminal-component.py', raw)
        self.assertIn('--child', raw)
        self.assertIn('status=$?', raw)
        self.assertIn('printf \'%s\\n\' "$status"', raw)
        self.assertIn('exit "$status"', raw)
        self.assertNotIn('exec ', raw)
        self.assertNotIn(' &', raw)


class TerminalDependencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        TerminalDiagnosticTests.setUpClass()
        cls.T = TerminalDiagnosticTests.T

    def environment(self, workspace):
        T = self.T
        request = dict(controller_sha='a' * 40, controller_tree='b' * 40,
                       candidate_sha='c' * 40, candidate_tree='d' * 40, dependency_base_sha='e' * 40)
        env = dict(PATH='/usr/bin:/bin', GITHUB_WORKSPACE=str(workspace), GITHUB_SHA='a' * 40,
            GITHUB_WORKFLOW_SHA='a' * 40,
            GITHUB_WORKFLOW_REF='p2pKit/P2pKit/.github/workflows/dependency-update-candidate.yml@refs/heads/test',
            GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_JOB='generate', GITHUB_REPOSITORY='p2pKit/P2pKit',
            GITHUB_ACTIONS='true', RUNNER_ENVIRONMENT='github-hosted', RUNNER_OS='macOS', RUNNER_ARCH='X64',
            RUNNER_TRACKING_ID='github_123-test', RUNNER_TEMP=str(workspace),
            DEPENDENCY_UPDATE_REQUEST=json.dumps(request), P2PKIT_CI_COMMAND_DEADLINE_NS='1000000000000')
        return {**T.evidence.audit_processes.ownership_environment(env, 'a' * 32, 'b' * 32,
            str(workspace / 'state'), str(workspace / 'gradle-home'), allow_new_context=True),
            T.evidence.audit_processes.PIPE_ENV: '[]'}

    def test_candidate_workflow_request_and_inherited_domain_must_all_match(self):
        T = self.T
        with tempfile.TemporaryDirectory(prefix='terminal-generator-') as tmp:
            root = Path(tmp).resolve(); candidate = root / 'candidate'; candidate.mkdir()
            env = self.environment(root)
            with patch.object(T, 'ROOT', candidate), patch.object(T.time, 'monotonic', return_value=100), \
                 patch.object(T.platform, 'system', return_value='Darwin'), patch.object(T.platform, 'machine', return_value='x86_64'):
                T.environment_admit(env, 'dependency-generate')
                for changed in ({'GITHUB_JOB': 'component'}, {'GITHUB_SHA': 'c' * 40},
                    {'GITHUB_EVENT_NAME': 'push'}, {'GITHUB_WORKFLOW_REF': 'p2pKit/P2pKit/.github/workflows/ci.yml@refs/heads/test'},
                    {'DEPENDENCY_UPDATE_REQUEST': '{}'}, {'GRADLE_USER_HOME': str(root / 'different')},
                    {'P2PKIT_AUDIT_STATE_DIR': str(root / 'different')}, {'P2PKIT_AUDIT_OWNERSHIP_CHAIN': ''},
                    {'P2PKIT_AUDIT_EXTRA': 'unexpected'}):
                    with self.subTest(changed=changed), self.assertRaises((T.ContextFailure, T.evidence.audit_processes.OwnershipError)):
                        T.environment_admit({**env, **changed}, 'dependency-generate')
        self.assertNotIn('dependency-generate', C.COMPONENTS)
        self.assertNotIn('dependency-generate', C.DIAGNOSTICS)
        self.assertEqual(T.command({}, 'dependency-generate'), [str(ROOT / 'gradlew'),
            'resolveAndLockAll', '--write-locks', '--write-verification-metadata', 'sha256', '--continue',
            '--no-configure-on-demand', '--no-daemon', '--max-workers=2', '--no-parallel', '--console=plain',
            '--init-script', 'gradle/dependency-submission-verification.init.gradle'])

    def test_inherited_deadline_rejects_missing_expired_future_and_malformed_values(self):
        T = self.T
        with patch.object(T.time, 'monotonic', return_value=100):
            self.assertEqual(T.dependency_deadline({'P2PKIT_CI_COMMAND_DEADLINE_NS': '1000000000000'}), 1000)
            for value in ('', '100000000000', '11000000000000', 'NaN', '1000000000000 PRIVATE', '-1', '1e12', True):
                with self.subTest(value=value), self.assertRaisesRegex(T.ContextFailure, '^DEPENDENCY_DEADLINE$'):
                    T.dependency_deadline({'P2PKIT_CI_COMMAND_DEADLINE_NS': value})

    def test_candidate_delta_allows_only_existing_locks_xml_not_product_or_new_files(self):
        T = self.T
        with tempfile.TemporaryDirectory(prefix='terminal-mutable-') as tmp:
            root = Path(tmp).resolve()
            def git(*argv):
                return subprocess.check_output(['git', '-C', str(root), *argv], stderr=subprocess.PIPE)
            git('init', '--quiet'); (root / 'gradle').mkdir()
            for name in ('gradle.lockfile', 'gradle/verification-metadata.xml', 'product.txt'):
                (root / name).write_text('original')
            (root / '.gitignore').write_text('build/\n')
            git('add', '.'); git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                                '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'synthetic')
            request = dict(controller_sha='a' * 40, controller_tree='b' * 40,
                           candidate_sha=git('rev-parse', 'HEAD').decode().strip(),
                           candidate_tree=git('rev-parse', 'HEAD^{tree}').decode().strip(), dependency_base_sha='e' * 40)
            with patch.object(T, 'ROOT', root):
                source, before = T.begin_source('dependency-generate', {'DEPENDENCY_UPDATE_REQUEST': json.dumps(request)})
                (root / 'gradle.lockfile').write_text('generated'); (root / 'gradle/verification-metadata.xml').write_text('generated')
                (root / 'build/reports').mkdir(parents=True); (root / 'build/reports/original.log').write_text('synthetic')
                T.finish_source('dependency-generate', source, before)
                (root / 'product.txt').write_text('changed')
                with self.assertRaisesRegex(T.dependency.UpdateError, 'NON_DEPENDENCY_SOURCE_CHANGED'):
                    T.finish_source('dependency-generate', source, before)
                (root / 'product.txt').write_text('original'); (root / 'unexpected').write_text('new')
                with self.assertRaisesRegex(T.dependency.UpdateError, 'CANDIDATE_ROSTER_CHANGED'):
                    T.finish_source('dependency-generate', source, before)
                (root / 'unexpected').unlink(); git('add', 'gradle.lockfile')
                with self.assertRaisesRegex(T.dependency.UpdateError, 'CANDIDATE_ROSTER_CHANGED'):
                    T.finish_source('dependency-generate', source, before)

    def test_generator_child_preserves_command_failure_cleanup_cancel_and_remaining_budget(self):
        T = self.T
        source = dict(commit='c' * 40, tree='d' * 40)
        for case in ('success', 'command-failure', 'cleanup', 'cancel-before', 'cancel-after', 'exhausted'):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix='terminal-generator-child-') as tmp, ExitStack() as stack:
                root = Path(tmp).resolve(); directory = root / 'private'; directory.mkdir()
                env = self.environment(root)
                if case == 'exhausted': env['P2PKIT_CI_COMMAND_DEADLINE_NS'] = '500000000000'
                if case == 'cancel-before': (directory / 'cancel').write_text('cancel')
                stack.enter_context(patch.object(T, 'ROOT', root))
                stack.enter_context(patch.object(T.private, 'read_json', return_value=dict(source=source, environment=env, component='dependency-generate')))
                stack.enter_context(patch.object(T, 'validate_config'))
                stack.enter_context(patch.object(T, 'begin_source', return_value=(source, {})))
                checked = stack.enter_context(patch.object(T, 'finish_source'))
                stack.enter_context(patch.object(T.terminal, 'terminal_ancestor', return_value={}))
                stack.enter_context(patch.object(T.pwd, 'getpwuid', return_value=Mock(pw_dir='/nonsecret', pw_name='synthetic')))
                stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
                writes = stack.enter_context(patch.object(T.private, 'write_json'))
                popen = stack.enter_context(patch.object(T.subprocess, 'Popen'))
                def execute(argv, **kwargs):
                    self.assertEqual(kwargs['timeout'], 450)
                    self.assertEqual(kwargs['private'], root / 'build/reports/dependency-generation')
                    self.assertEqual(argv, T.command(env, 'dependency-generate'))
                    self.assertFalse(kwargs['cancelled']())
                    for key in T.DEPENDENCY_ENVIRONMENT:
                        self.assertEqual(kwargs['environment'][key], env[key])
                    if case == 'cancel-after': (directory / 'cancel').write_text('cancel')
                    return dict(code='COMMAND_FAILED' if case == 'command-failure' else 'PASS',
                                cleanupKnown=case != 'cleanup', capturesClosed=case != 'cleanup', exitCode=7 if case == 'command-failure' else 0)
                executed = stack.enter_context(patch.object(T.evidence, 'run_command', side_effect=execute))
                if case in ('success', 'command-failure'):
                    self.assertEqual(T.child(directory / 'config.json'), 0 if case == 'success' else 1)
                else:
                    with self.assertRaises(T.ContextFailure): T.child(directory / 'config.json')
                popen.assert_not_called()
                self.assertGreaterEqual(checked.call_count, 1)
                self.assertEqual(executed.call_count, 0 if case in ('cancel-before', 'exhausted') else 1)
                expected = 0 if case == 'success' else 1 if case == 'command-failure' else 125
                writes.assert_called_with(directory / 'child-result.json', dict(source=source, exitCode=expected))

    def test_generator_compiler_native_and_child_environments_never_receive_provenance_token(self):
        T = self.T
        source = dict(commit='c' * 40, tree='d' * 40)
        with tempfile.TemporaryDirectory(prefix='terminal-generator-parent-') as tmp, ExitStack() as stack:
            root = Path(tmp).resolve(); env = {**self.environment(root), 'GH_TOKEN': 'PRIVATE_TOKEN',
                'GITHUB_TOKEN': 'PRIVATE_TOKEN', 'ORG_GRADLE_PROJECT_signingInMemoryKey': 'PRIVATE_KEY'}
            stack.enter_context(patch.dict(T.os.environ, env, clear=True))
            stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
            stack.enter_context(patch.object(T, 'environment_admit'))
            stack.enter_context(patch.object(T, 'validate_config'))
            stack.enter_context(patch.object(T, 'begin_source', return_value=(source, {})))
            stack.enter_context(patch.object(T, 'finish_source'))
            stack.enter_context(patch.object(T.private, 'read_json', return_value={}))
            stack.enter_context(patch.object(T, 'validate_result'))
            writes = stack.enter_context(patch.object(T.private, 'write_json'))
            compile_call = stack.enter_context(patch.object(T.evidence, 'run_command', return_value=dict(code='PASS', cleanupKnown=True, capturesClosed=True)))
            popen = stack.enter_context(patch.object(T.subprocess, 'Popen')); popen.return_value.poll.return_value = 0
            waited = stack.enter_context(patch.object(T, 'wait_controller', return_value=0))
            self.assertEqual(T.run('dependency-generate'), 0)
            self.assertEqual(waited.call_args.args[3], 940)
            observed = (compile_call.call_args.kwargs['environment'], popen.call_args.kwargs['env'], writes.call_args_list[0].args[1]['environment'])
            for environment in observed:
                for key in ('GH_TOKEN', 'GITHUB_TOKEN', 'ORG_GRADLE_PROJECT_signingInMemoryKey'):
                    self.assertNotIn(key, environment)
                for key in T.DEPENDENCY_ENVIRONMENT:
                    self.assertEqual(environment[key], env[key])

    def test_native_generator_requires_same_deadline_and_owned_domain_not_new_context(self):
        native = (ROOT / 'scripts/diagnostics/apple-terminal-context.m').read_text()
        for text in ('mach_absolute_time()', '10800ULL * 1000000000ULL',
                     'modularRemaining(modularDeadline) <= 450', 'childBound = @(remaining - 120)',
                     'P2PKIT_CI_COMMAND_DEADLINE_NS', 'P2PKIT_AUDIT_OWNERSHIP_DOMAINS',
                     '![value isEqualToString:[NSString stringWithUTF8String:original]]',
                     'if (modularEnvironment.count != 9) break;'):
            self.assertIn(text, native)
        self.assertNotIn('GH_TOKEN', native)
        self.assertNotIn('GITHUB_TOKEN', native)
        self.assertEqual(self.T.PROFILES['dependency-generate'], ('modular-dependency-generate', 10800))

    def test_linux_dependency_generate_admits_darwinkit_and_bypasses_appkit(self):
        T = self.T
        source = dict(commit='c' * 40, tree='d' * 40)
        with tempfile.TemporaryDirectory(prefix='terminal-generator-linux-') as tmp, ExitStack() as stack:
            root = Path(tmp).resolve(); candidate = root / 'candidate'; candidate.mkdir()
            env = {
                **self.environment(root),
                'RUNNER_OS': 'Linux',
                'RUNNER_ARCH': 'X64',
                'DARWINKIT_IOS_ALL_ACTIVE': '1',
                'XTOOL_KONAN_TARGET': 'all_ios',
                'GH_TOKEN': 'PRIVATE_TOKEN',
            }
            stack.enter_context(patch.object(T, 'ROOT', candidate))
            stack.enter_context(patch.dict(T.os.environ, env, clear=True))
            stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
            stack.enter_context(patch.object(T.platform, 'system', return_value='Linux'))
            stack.enter_context(patch.object(T.platform, 'machine', return_value='x86_64'))
            stack.enter_context(patch.object(T, 'validate_config'))
            stack.enter_context(patch.object(T, 'begin_source', return_value=(source, {})))
            stack.enter_context(patch.object(T, 'finish_source'))
            popen = stack.enter_context(patch.object(T.subprocess, 'Popen'))
            self.assertIn('DARWINKIT_IOS_ALL_ACTIVE', T.allowed_environment('dependency-generate'))
            self.assertIn('XTOOL_KONAN_TARGET', T.allowed_environment('dependency-generate'))
            def execute(argv, **kwargs):
                self.assertEqual(argv, T.command(env, 'dependency-generate'))
                self.assertEqual(kwargs['cwd'], candidate)
                self.assertEqual(kwargs['environment']['DARWINKIT_IOS_ALL_ACTIVE'], '1')
                self.assertEqual(kwargs['environment']['XTOOL_KONAN_TARGET'], 'all_ios')
                self.assertIn('HOME', kwargs['environment'])
                self.assertNotIn('GH_TOKEN', kwargs['environment'])
                self.assertTrue(kwargs['private'].parent.is_dir())
                kwargs['private'].mkdir(mode=0o700)
                return dict(code='PASS', cleanupKnown=True, capturesClosed=True, exitCode=0)
            executed = stack.enter_context(patch.object(T.evidence, 'run_command', side_effect=execute))
            self.assertEqual(T.run('dependency-generate'), 0)
            self.assertEqual(executed.call_count, 1)
            self.assertTrue((candidate / 'build/reports/dependency-generation/result.json').is_file())
            popen.assert_not_called()


class TerminalReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        TerminalDiagnosticTests.setUpClass()
        cls.T = TerminalDiagnosticTests.T

    def fixture(self, root, recovery=False, version='0.8.0-rc16'):
        T = self.T
        workspace = root / 'workspace'; workspace.mkdir()
        original = workspace / 'original' if recovery else workspace
        controller = workspace / 'controller' if recovery else workspace
        if recovery: original.mkdir(); controller.mkdir()
        def git(*argv):
            return subprocess.check_output(['git', '-C', str(original), *argv], stderr=subprocess.PIPE).decode().strip()
        git('init', '--quiet'); (original / 'scripts').mkdir()
        (original / 'scripts/check-published-consumers.sh').write_text('#!/bin/bash\nexit 0\n')
        group = 'io.github.apdelrahman1911' if version == '0.8.0-rc2' else 'io.github.p2pkit'
        (original / 'gradle.properties').write_text('GROUP=' + group + '\nVERSION_NAME=' + version + '\n')
        git('add', '.'); git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'synthetic original')
        source = dict(commit=git('rev-parse', 'HEAD'), tree=git('rev-parse', 'HEAD^{tree}'))
        runner = root / 'runtime'; runner.mkdir()
        directory = runner / 'consumer-command'; directory.mkdir(mode=0o700)
        for name in ('home', 'tmp'): (directory / name).mkdir(mode=0o700)
        ref = 'refs/heads/main' if recovery else 'refs/tags/v' + version
        workflow = 'recover-maven-central.yml' if recovery else 'publish-maven-central.yml'
        metadata = dict(GITHUB_WORKSPACE=str(workspace), RUNNER_TEMP=str(runner), GITHUB_REF=ref,
            GITHUB_SHA='a' * 40 if recovery else source['commit'], GITHUB_WORKFLOW_SHA='a' * 40 if recovery else source['commit'],
            GITHUB_WORKFLOW_REF='p2pKit/P2pKit/.github/workflows/' + workflow + '@' + ref,
            GITHUB_JOB='verify-recovery' if recovery else 'publish-release',
            GITHUB_EVENT_NAME='workflow_dispatch' if recovery else 'push', GITHUB_REPOSITORY='p2pKit/P2pKit',
            GITHUB_ACTIONS='true', RUNNER_ENVIRONMENT='github-hosted', RUNNER_OS='macOS', RUNNER_ARCH='X64',
            RUNNER_TRACKING_ID='github_fixture')
        safe = dict(PATH='/usr/bin:/bin', JAVA_HOME='/sdk17', ANDROID_HOME='/android', SDKROOT='/sdk', CI='true',
            HOME=str(directory / 'home'), TMPDIR=str(directory / 'tmp'), P2PKIT_CONSUMER_PROFILE='complete',
            P2PKIT_CONSUMER_REPOSITORY_URL='https://repo.maven.apache.org/maven2', P2PKIT_CONSUMER_WORK_DIR=str(directory / 'consumer'))
        env = {**metadata, **safe, 'GRADLE_USER_HOME': str(directory / 'consumer/gradle-home'),
               'P2PKIT_CI_COMMAND_DEADLINE_NS': '1000000000000'}
        raw = (original / 'scripts/check-published-consumers.sh').read_bytes()
        released = dict(source=source, directory=str(directory), script=dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
        return controller, original, directory, metadata, safe, env, released

    def test_release_context_preserves_two_fixed_sources_jobs_refs_and_provider_caps(self):
        T = self.T
        for recovery in (False, True):
            with self.subTest(recovery=recovery), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                controller, original, directory, metadata, safe, env, released = self.fixture(Path(tmp).resolve(), recovery)
                stack.enter_context(patch.object(T, 'ROOT', controller))
                stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
                stack.enter_context(patch.object(T.platform, 'system', return_value='Darwin'))
                stack.enter_context(patch.object(T.platform, 'machine', return_value='x86_64'))
                T.environment_admit(env, 'release-consumers')
                self.assertEqual(T.release_context(env), (original, 5400 if recovery else 14400))
                self.assertEqual(T.command(env, 'release-consumers'), ['bash', str(original / 'scripts/check-published-consumers.sh')])
                self.assertEqual(T.release_source_check(released, env), directory)
                for change in ({'GITHUB_JOB': 'other'}, {'GITHUB_EVENT_NAME': 'pull_request'},
                    {'GITHUB_REF': 'refs/heads/other'}, {'GITHUB_WORKFLOW_SHA': 'b' * 40},
                    {'RUNNER_ARCH': 'ARM64'}, {'P2PKIT_AUDIT_JOB_ID': 'inherited'},
                    {'P2PKIT_CI_COMMAND_DEADLINE_NS': str((100 + (5401 if recovery else 14401)) * 1000000000)}):
                    with self.subTest(change=change), self.assertRaises(T.ContextFailure):
                        T.environment_admit({**env, **change}, 'release-consumers')
                (original / 'scripts/check-published-consumers.sh').write_text('changed')
                with self.assertRaisesRegex(T.dependency.UpdateError, 'SOURCE_DIRTY'):
                    T.release_source_check(released, env)

    def test_public_api_does_not_forward_credentials_or_override_original_version(self):
        T = self.T
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            controller, original, directory, metadata, safe, env, released = self.fixture(Path(tmp).resolve(), True)
            stack.enter_context(patch.object(T, 'ROOT', controller))
            stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
            stack.enter_context(patch.object(T.platform, 'system', return_value='Darwin'))
            stack.enter_context(patch.object(T.platform, 'machine', return_value='x86_64'))
            stack.enter_context(patch.dict(T.os.environ, {**metadata, 'GH_TOKEN': 'PRIVATE', 'MAVEN_PASSWORD': 'PRIVATE'}, clear=True))
            run = stack.enter_context(patch.object(T, 'run', return_value={'code': 'PASS'}))
            self.assertEqual(T.run_release_consumers(original, released['source'], safe, directory, 1000), {'code': 'PASS'})
            self.assertEqual(run.call_args.kwargs['released'], released)
            effective = run.call_args.kwargs['environment']
            self.assertEqual(effective, env)
            self.assertNotIn('PRIVATE', json.dumps(effective))
            for changed in ({'GH_TOKEN': 'PRIVATE'}, {'JAVA_TOOL_OPTIONS': 'PRIVATE'},
                            {'P2PKIT_CONSUMER_REPOSITORY_URL': 'https://PRIVATE'}, {'HOME': '/PRIVATE'}):
                with self.subTest(changed=changed), self.assertRaises(T.ContextFailure):
                    T.run_release_consumers(original, released['source'], {**safe, **changed}, directory, 1000)
            for deadline in (float('nan'), float('inf'), True, 100, 6000):
                with self.subTest(deadline=deadline), self.assertRaises(T.ContextFailure):
                    T.run_release_consumers(original, released['source'], safe, directory, deadline)
            with self.assertRaisesRegex(T.ContextFailure, 'SOURCE_PATH'):
                T.run_release_consumers(controller, released['source'], safe, directory, 1000)
            with self.assertRaises(T.ContextFailure):
                T.run_release_consumers(original, {**released['source'], 'version': 'override'}, safe, directory, 1000)
            self.assertEqual(run.call_count, 1)

    def test_release_child_preserves_fresh_home_original_script_and_closed_failure(self):
        T = self.T
        for case in ('pass', 'command-failure', 'cleanup', 'cancel'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                controller, original, directory, metadata, safe, env, released = self.fixture(Path(tmp).resolve(), True)
                native = Path(metadata['RUNNER_TEMP']) / 'ci-terminal-child'; native.mkdir(mode=0o700)
                source = dict(commit=metadata['GITHUB_SHA'], tree='b' * 40)
                config = dict(source=source, environment=env, component='release-consumers', release=released)
                stack.enter_context(patch.object(T, 'ROOT', controller))
                stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
                stack.enter_context(patch.object(T.private, 'read_json', return_value=config))
                stack.enter_context(patch.object(T, 'validate_config'))
                stack.enter_context(patch.object(T, 'begin_source', return_value=(source, None)))
                stack.enter_context(patch.object(T, 'finish_source'))
                # Original Git validation is covered above; do not let this
                # child-only Popen spy intercept its real subprocess fixture.
                stack.enter_context(patch.object(T, 'release_source_check', return_value=directory))
                stack.enter_context(patch.object(T.terminal, 'terminal_ancestor', return_value={}))
                stack.enter_context(patch.object(T.pwd, 'getpwuid', return_value=Mock(pw_dir='/PRIVATE_ACCOUNT_HOME', pw_name='synthetic')))
                popen = stack.enter_context(patch.object(T.subprocess, 'Popen'))
                def execute(argv, **kwargs):
                    self.assertEqual(argv, ['bash', str(original / 'scripts/check-published-consumers.sh')])
                    self.assertEqual(kwargs['cwd'], original)
                    self.assertEqual(kwargs['timeout'], 450)
                    self.assertIs(kwargs['create_gradle_home'], False)
                    for key in ('HOME', 'TMPDIR', 'GRADLE_USER_HOME', 'P2PKIT_CONSUMER_WORK_DIR'):
                        self.assertEqual(kwargs['environment'][key], env[key])
                    self.assertFalse(kwargs['cancelled']())
                    kwargs['private'].mkdir()
                    if case == 'cancel': (native / 'cancel').write_text('cancel')
                    return dict(code='COMMAND_FAILED' if case == 'command-failure' else 'PASS',
                        exitCode=7 if case == 'command-failure' else 0, timedOut=False,
                        cleanupKnown=case != 'cleanup', capturesClosed=case != 'cleanup')
                stack.enter_context(patch.object(T.evidence, 'run_command', side_effect=execute))
                if case in ('pass', 'command-failure'):
                    self.assertEqual(T.child(native / 'config.json'), 0 if case == 'pass' else 1)
                else:
                    with self.assertRaises(T.ContextFailure): T.child(native / 'config.json')
                popen.assert_not_called()
                result = json.loads((native / 'child-result.json').read_text())
                self.assertEqual(result['exitCode'], 0 if case == 'pass' else 1 if case == 'command-failure' else 125)

    def test_release_log_requires_closed_capture_and_preserves_original_nonzero(self):
        T = self.T
        for case in ('pass', 'failure', 'unknown', 'limit', 'symlink'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp).resolve(); capture = directory / 'capture'; capture.mkdir()
                outcome = dict(code='COMMAND_FAILED' if case == 'failure' else 'PASS',
                    exitCode=7 if case == 'failure' else 0, timedOut=False, cleanupKnown=case != 'unknown', capturesClosed=case != 'unknown')
                (capture / 'result.json').write_text(json.dumps(outcome)); (capture / 'result.json').chmod(0o600)
                (capture / 'stdout.log').write_bytes(b'out'); (capture / 'stderr.log').write_bytes(b'err')
                if case == 'symlink':
                    (capture / 'stderr.log').unlink(); (capture / 'stderr.log').symlink_to(capture / 'stdout.log')
                with patch.object(T.evidence, 'MAX_LOG_BYTES', 5 if case == 'limit' else 64 * 1024 * 1024):
                    if case in ('unknown', 'limit', 'symlink'):
                        with self.assertRaises((T.ContextFailure, T.private.ContextFailure)):
                            T.release_outcome(directory)
                        self.assertFalse((directory / 'command.log').exists())
                    else:
                        self.assertEqual(T.release_outcome(directory), outcome)
                        self.assertEqual((directory / 'command.log').read_bytes(), b'outerr')
                        self.assertEqual((directory / 'command.log').stat().st_mode & 0o777, 0o600)

    def test_release_parent_never_returns_inner_pass_before_native_source_and_cancel_finalization(self):
        T = self.T
        for failure in ('none', 'native', 'original-source', 'cancel-before', 'cancel-after'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                controller, original, directory, metadata, safe, env, released = self.fixture(Path(tmp).resolve(), True)
                source = dict(commit=metadata['GITHUB_SHA'], tree='b' * 40)
                stack.enter_context(patch.object(T, 'ROOT', controller))
                stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
                stack.enter_context(patch.object(T, 'environment_admit'))
                stack.enter_context(patch.object(T, 'validate_config'))
                stack.enter_context(patch.object(T, 'begin_source', return_value=(source, None)))
                finish = stack.enter_context(patch.object(T, 'finish_source'))
                original_check = stack.enter_context(patch.object(T, 'release_source_check',
                    side_effect=T.ContextFailure('SOURCE_CHANGED') if failure == 'original-source' else None))
                stack.enter_context(patch.object(T.private, 'read_json', return_value={}))
                stack.enter_context(patch.object(T, 'validate_result',
                    side_effect=T.ContextFailure('APPLICATION_FINALIZATION') if failure == 'native' else None))
                outcome = dict(code='PASS', exitCode=0, timedOut=False, cleanupKnown=True, capturesClosed=True)
                capture = stack.enter_context(patch.object(T, 'release_outcome', return_value=outcome))
                popen = stack.enter_context(patch.object(T.subprocess, 'Popen'))
                popen.return_value.poll.return_value = 0
                def compile_result(*args, **kwargs):
                    self.assertEqual(kwargs['timeout'], 90)
                    self.assertIs(kwargs['create_gradle_home'], False)
                    self.assertFalse((directory / 'consumer').exists())
                    self.assertEqual(kwargs['environment']['HOME'], safe['HOME'])
                    if failure == 'cancel-before': kwargs['cancelled'].__self__.set()
                    return dict(code='PASS', cleanupKnown=True, capturesClosed=True)
                stack.enter_context(patch.object(T.evidence, 'run_command', side_effect=compile_result))
                def wait(process, native, cancelled, deadline):
                    self.assertEqual(deadline, 940)
                    if failure == 'cancel-after': cancelled.set()
                    return 0
                stack.enter_context(patch.object(T, 'wait_controller', side_effect=wait))
                if failure == 'none':
                    self.assertEqual(T.run('release-consumers', released=released, environment=env), outcome)
                    capture.assert_called_once_with(directory)
                else:
                    expected = {'native': 'APPLICATION_FINALIZATION', 'original-source': 'SOURCE_CHANGED',
                                'cancel-before': 'CANCELLED', 'cancel-after': 'CANCELLED'}[failure]
                    with self.assertRaisesRegex(T.ContextFailure, '^' + expected + '$'):
                        T.run('release-consumers', released=released, environment=env)
                    capture.assert_not_called()
                finish.assert_called_once()
                original_check.assert_called_once()
                self.assertEqual(popen.call_count, 0 if failure == 'cancel-before' else 1)

    def test_release_native_profile_is_closed_and_does_not_eagerly_create_borrowed_home(self):
        T = self.T
        self.assertNotIn('release-consumers', C.COMPONENTS)
        self.assertNotIn('release-consumers', C.DIAGNOSTICS)
        native = (ROOT / 'scripts/diagnostics/apple-terminal-context.m').read_text()
        for text in ('@"release-consumers":@"modular-release-consumers"', 'if (modularGenerate || modularRelease)',
                     'modularRemaining(modularDeadline) > maximum', '14400 :', '5400 : 0',
                     '![modularDeadline isEqualToString:[NSString stringWithUTF8String:original]]'):
            self.assertIn(text, native)
        source = (ROOT / 'scripts/run-ci-terminal-component.py').read_text()
        self.assertIn("choices=tuple(name for name in PROFILES if name != 'release-consumers')", source)
        self.assertIn("timeout=90, cancelled=cancelled.is_set, **({'create_gradle_home': False} if releasing else {}))", source)

    def test_linux_release_consumers_runs_directly_with_darwinkit_env_and_zero_darwin_terminal(self):
        T = self.T
        for recovery in (False, True):
            with self.subTest(recovery=recovery), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                controller, original, directory, metadata, safe, env, released = self.fixture(Path(tmp).resolve(), recovery)
                metadata['RUNNER_OS'] = 'Linux'
                darwinkit_env = {
                    'DARWINKIT_IOS_ALL_ACTIVE': '1',
                    'DARWINKIT_INIT_GRADLE': '/tmp/darwinkit-ios-all.gradle',
                    'DARWINKIT_KN_HOME': '/tmp/darwinkit-kn',
                    'XTOOL_WORK': '/tmp/darwinkit-ios-all',
                    'XTOOL_KONAN_TARGET': 'all_ios',
                    'XTOOL_KONAN_TARGETS': 'ios_arm64,ios_simulator_arm64,ios_x64',
                }
                linux_safe = {**safe, **darwinkit_env}
                linux_env = {**env, 'RUNNER_OS': 'Linux', **darwinkit_env}
                source = dict(commit=metadata['GITHUB_SHA'], tree='b' * 40)
                stack.enter_context(patch.object(T, 'ROOT', controller))
                stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
                stack.enter_context(patch.object(T.platform, 'system', return_value='Linux'))
                stack.enter_context(patch.object(T.platform, 'machine', return_value='x86_64'))
                stack.enter_context(patch.dict(T.os.environ, {**metadata, 'GH_TOKEN': 'PRIVATE'}, clear=True))
                stack.enter_context(patch.object(T, 'begin_source', return_value=(source, None)))
                finish = stack.enter_context(patch.object(T, 'finish_source'))
                stack.enter_context(patch.object(T, 'validate_config'))
                wait_ctrl = stack.enter_context(patch.object(T, 'wait_controller'))
                def execute(argv, **kwargs):
                    self.assertEqual(argv, ['bash', str(original / 'scripts/check-published-consumers.sh')])
                    self.assertEqual(kwargs['cwd'], original)
                    self.assertIs(kwargs['create_gradle_home'], False)
                    for key, val in darwinkit_env.items():
                        self.assertEqual(kwargs['environment'][key], val)
                    self.assertNotIn('GH_TOKEN', kwargs['environment'])
                    capture = kwargs['private']
                    capture.mkdir(mode=0o700)
                    (capture / 'stdout.log').write_bytes(b'ok\n')
                    (capture / 'stderr.log').write_bytes(b'')
                    return dict(code='PASS', exitCode=0, timedOut=False, cleanupKnown=True, capturesClosed=True)
                stack.enter_context(patch.object(T.evidence, 'run_command', side_effect=execute))
                result = T.run_release_consumers(original, released['source'], linux_safe, directory, 1000)
                self.assertEqual(result['code'], 'PASS')
                self.assertEqual((directory / 'command.log').read_bytes(), b'ok\n')
                wait_ctrl.assert_not_called()
                finish.assert_called_once()
                # Non-release components must still reject Linux host admission.
                with self.assertRaises(T.ContextFailure):
                    T.environment_admit(linux_env, 'jmdns-diagnostic')

    def test_linux_dependency_generate_runs_directly_with_home_reports_parent_and_darwinkit_env(self):
        T = self.T
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            workspace = root / 'workspace'
            candidate = workspace / 'candidate'
            runner_temp = root / 'temp'
            gradle_home = root / 'gradle-home'
            state_dir = root / 'audit-state'
            for directory in (candidate, runner_temp, gradle_home, state_dir):
                directory.mkdir(parents=True)
            commit = 'a' * 40
            tree = 'b' * 40
            request = {
                'controller_sha': commit, 'controller_tree': tree,
                'candidate_sha': commit, 'candidate_tree': tree,
                'dependency_base_sha': commit,
            }
            audit = T.evidence.audit_processes
            domain = {'job': 'job-1', 'state': str(state_dir), 'home': str(gradle_home)}
            darwinkit_env = {
                'DARWINKIT_IOS_ALL_ACTIVE': '1',
                'DARWINKIT_INIT_GRADLE': '/tmp/darwinkit-ios-all.gradle',
                'DARWINKIT_KN_HOME': '/tmp/darwinkit-kn',
                'XTOOL_WORK': '/tmp/darwinkit-ios-all',
                'XTOOL_KONAN_TARGET': 'all_ios',
                'XTOOL_KONAN_TARGETS': 'ios_arm64,ios_simulator_arm64,ios_x64',
            }
            linux_env = {
                'PATH': '/usr/bin:/bin',
                'CI': 'true',
                'GITHUB_ACTIONS': 'true',
                'RUNNER_ENVIRONMENT': 'github-hosted',
                'RUNNER_OS': 'Linux',
                'RUNNER_ARCH': 'X64',
                'RUNNER_TEMP': str(runner_temp),
                'RUNNER_TRACKING_ID': 'track-1',
                'GITHUB_REPOSITORY': 'p2pKit/P2pKit',
                'GITHUB_EVENT_NAME': 'workflow_dispatch',
                'GITHUB_WORKFLOW_REF': 'p2pKit/P2pKit/.github/workflows/dependency-update-candidate.yml@refs/heads/main',
                'GITHUB_SHA': commit,
                'GITHUB_WORKFLOW_SHA': commit,
                'GITHUB_WORKSPACE': str(workspace),
                'GITHUB_JOB': 'generate',
                'GRADLE_USER_HOME': str(gradle_home),
                'DEPENDENCY_UPDATE_REQUEST': json.dumps(request),
                'P2PKIT_CI_COMMAND_DEADLINE_NS': str(int((100 + 3600) * 1_000_000_000)),
                audit.JOB_ENV: 'job-1',
                audit.CHAIN_ENV: 'job-1',
                audit.DOMAINS_ENV: json.dumps([domain]),
                audit.STATE_ENV: str(state_dir),
                audit.PIPE_ENV: '0',
                'GH_TOKEN': 'PRIVATE',
                **darwinkit_env,
            }
            source = {'commit': commit, 'tree': tree}
            stack.enter_context(patch.object(T, 'ROOT', candidate))
            stack.enter_context(patch.object(T.time, 'monotonic', return_value=100))
            stack.enter_context(patch.object(T.platform, 'system', return_value='Linux'))
            stack.enter_context(patch.object(T.platform, 'machine', return_value='x86_64'))
            stack.enter_context(patch.object(audit, 'ownership_domains', return_value=[domain]))
            stack.enter_context(patch.object(T, 'begin_source', return_value=(source, None)))
            finish = stack.enter_context(patch.object(T, 'finish_source'))
            stack.enter_context(patch.object(T, 'validate_config'))
            wait_ctrl = stack.enter_context(patch.object(T, 'wait_controller'))
            seen = {}
            def execute(argv, **kwargs):
                reports = kwargs['private']
                self.assertEqual(reports, candidate / 'build/reports/dependency-generation')
                self.assertTrue(reports.parent.is_dir())
                self.assertEqual(kwargs['cwd'], candidate)
                self.assertIn('HOME', kwargs['environment'])
                self.assertTrue(kwargs['environment']['HOME'])
                self.assertNotIn('GH_TOKEN', kwargs['environment'])
                for key, val in darwinkit_env.items():
                    self.assertEqual(kwargs['environment'][key], val)
                reports.mkdir(mode=0o700)
                seen['called'] = True
                return dict(code='PASS', exitCode=0, timedOut=False, cleanupKnown=True, capturesClosed=True)
            stack.enter_context(patch.object(T.evidence, 'run_command', side_effect=execute))
            import io
            from contextlib import redirect_stdout
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = T.run('dependency-generate', environment=linux_env)
            self.assertEqual(code, 0)
            self.assertTrue(seen.get('called'))
            self.assertIn('CI_TERMINAL FINALIZED PASS', stdout.getvalue())
            result_json = candidate / 'build/reports/dependency-generation/result.json'
            self.assertTrue(result_json.is_file())
            self.assertEqual(json.loads(result_json.read_text())['code'], 'PASS')
            wait_ctrl.assert_not_called()
            finish.assert_called_once()
            # Unclean capture must fail closed with GENERATION_CLEANUP.
            stack.enter_context(patch.object(T.evidence, 'run_command',
                return_value=dict(code='PASS', exitCode=0, timedOut=False, cleanupKnown=False, capturesClosed=True)))
            (candidate / 'build/reports/dependency-generation/result.json').unlink()
            with self.assertRaisesRegex(T.ContextFailure, '^GENERATION_CLEANUP$'):
                T.run('dependency-generate', environment=linux_env)



class RemoteConsumerToolOrderTests(unittest.TestCase):
    def exercise(self, component, *, consumer_exit=0, tools_fail=False):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            work = root / 'consumer'
            events = []
            def tools(selected):
                self.assertEqual(selected, component)
                events.append('tools')
                (work / 'gradle-home').mkdir(parents=True, exist_ok=True)
                if tools_fail:
                    raise RuntimeError('synthetic tool refusal')
            def command(argv, **kwargs):
                if argv == ['fixed-consumer']:
                    events.append('consumer')
                    if component == 'published-consumers-diagnostic':
                        # Exact invariant of the unchanged script: borrowed work
                        # is absent or empty before the script creates its home.
                        self.assertTrue(not work.exists() or not any(work.iterdir()))
                    (work / 'gradle-home').mkdir(parents=True, exist_ok=True)
                    return Mock(returncode=consumer_exit)
                self.assertEqual(argv, ['./gradlew', '--stop'])
                events.append('stop')
                return Mock(returncode=0)
            stack.enter_context(patch.object(C, 'ROOT', root))
            stack.enter_context(patch.object(C, 'record_tools', side_effect=tools))
            stack.enter_context(patch.object(C, 'commands', return_value=[('fixed-consumer', ['fixed-consumer'])]))
            stack.enter_context(patch.object(C.subprocess, 'run', side_effect=command))
            if tools_fail:
                with self.assertRaisesRegex(RuntimeError, '^synthetic tool refusal$'):
                    C.execute(component)
            else:
                self.assertEqual(C.execute(component), consumer_exit)
            result = json.loads((root / 'build/reports/ci-component' / (component + '.json')).read_text())
            self.assertEqual(result['exitCode'], consumer_exit or (125 if tools_fail else 0))
            self.assertEqual([task['task'] for task in result['tasks']],
                             ['fixed-consumer', *(['component-setup'] if tools_fail else []), 'gradle-stop'])
            return events

    def test_remote_empty_work_survives_real_tool_probe_order(self):
        self.assertEqual(self.exercise('published-consumers-diagnostic'), ['consumer', 'tools', 'stop'])

    def test_failed_consumer_retains_exit_and_records_tools_and_stop(self):
        self.assertEqual(self.exercise('published-consumers-diagnostic', consumer_exit=7), ['consumer', 'tools', 'stop'])

    def test_tool_failure_still_fails_and_stops_gradle(self):
        self.assertEqual(self.exercise('published-consumers-diagnostic', tools_fail=True), ['consumer', 'tools', 'stop'])

    def test_ordinary_source_consumers_keep_tool_preflight(self):
        self.assertEqual(self.exercise('consumers'), ['tools', 'consumer', 'stop'])

if __name__ == '__main__': unittest.main()
