import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
REPO = HARNESS.parents[2]


class ConfigurationTest(unittest.TestCase):
    def test_vm_credentials_are_private_persistent_and_resolve_compose(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'vm.env'
            command = ['bash', str(HARNESS / 'vm-env.sh'), str(path)]
            subprocess.run(command, check=True, capture_output=True)
            original = path.read_bytes()
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            env = {k: v for k, v in os.environ.items() if not k.startswith('SYSARMOR_')}
            result = subprocess.run(
                ['docker', 'compose', '--env-file', str(path), '-f',
                 'deploy/compose/platform.yaml', '-f', 'deploy/compose/vm-topology.yaml',
                 'config', '--quiet'], cwd=REPO, env=env, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_manager_rejects_missing_dependencies_before_starting(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith('SYSARMOR_')}
        env['SYSARMOR_POSTGRES_DSN'] = 'postgres://test.invalid/test'
        result = subprocess.run(
            ['bash', '-c', 'set -eu; source "$1/lib/common.sh"; sa_start_postgres_manager',
             'test', str(HARNESS)], env=env, capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SYSARMOR_KAFKA_BROKERS', result.stderr)

    def test_manager_receives_dependencies_and_temporary_pki(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = Path(directory) / 'sysarmor-manager'
            manager.write_text('#!/usr/bin/env bash\nset -eu\n'
                               'test -s "$SYSARMOR_AGENT_CA_CERT"\n'
                               'test -s "$SYSARMOR_AGENT_CA_KEY"\n'
                               'test -s "$SYSARMOR_ARTIFACT_PUBLIC_KEY"\n'
                               'printf "%s\\n" "$@" > "$TMP/arguments"\n')
            manager.chmod(0o755)
            env = os.environ | {'TMP': directory, 'BIN': directory, 'REPO_ROOT': str(REPO),
                                'MANAGER_PORT': '12345', 'SYSARMOR_POSTGRES_DSN': 'test-dsn',
                                'SYSARMOR_KAFKA_BROKERS': 'broker.test:9092',
                                'SYSARMOR_OPENSEARCH_URL': 'http://search.test:9200'}
            subprocess.run(['bash', '-c', 'set -eu; source "$1/lib/common.sh"; '
                            'sa_start_postgres_manager; wait "$MGR_PID"', 'test', str(HARNESS)],
                           env=env, capture_output=True, check=True)
            args = (Path(directory) / 'arguments').read_text().splitlines()
            self.assertEqual(args[args.index('--kafka-brokers') + 1], 'broker.test:9092')
            self.assertEqual(args[args.index('--opensearch-url') + 1], 'http://search.test:9200')
