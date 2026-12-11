"""Check resolved Compose paths without starting containers."""

import json
from pathlib import Path
import shutil
import subprocess
import unittest


REPO = Path(__file__).resolve().parents[2]


@unittest.skipUnless(shutil.which("docker"), "Docker CLI is required")
class DeploymentPathsTest(unittest.TestCase):
    def test_compose_paths_resolve_for_platform_and_vm(self):
        for vm in (False, True):
            with self.subTest(vm=vm):
                command = ["docker", "compose", "--env-file",
                           "deploy/.env.example", "-f",
                           "deploy/compose/platform.yaml"]
                if vm:
                    command += ["-f", "deploy/compose/vm-topology.yaml"]
                result = subprocess.run(
                    command + ["config", "--format", "json"], cwd=REPO,
                    capture_output=True, text=True, check=True,
                )
                services = json.loads(result.stdout)["services"]
                for name, service in services.items():
                    build = service.get("build")
                    if build:
                        context = Path(build["context"]).resolve()
                        self.assertTrue(context.is_dir(), name)
                        self.assertTrue(
                            (context / build.get("dockerfile", "Dockerfile")).is_file(),
                            name,
                        )
                    for volume in service.get("volumes", []):
                        if volume["type"] != "bind":
                            continue
                        source = Path(volume["source"])
                        # Generated packages and PKI are not source assets.
                        if "dist" in source.parts or "runtime" in source.parts:
                            continue
                        self.assertTrue(source.exists(), f"{name}: {source}")
