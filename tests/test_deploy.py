"""Deployment orchestration checks using isolated SSH/SCP stand-ins."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DeployTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.tools = self.path / "tools"
        self.tools.mkdir()
        self.binary = self.path / "binary with spaces"
        header = bytearray(64)
        header[:8] = b"\x7fELF\x02\x01\x01\x09"
        header[16:20] = b"\x03\0\x3e\0"
        self.binary.write_bytes(header)
        self.log = self.path / "calls.jsonl"
        stub = r'''#!/usr/bin/env python3
import json,os,sys,shutil
from pathlib import Path
name=Path(sys.argv[0]).name
args=sys.argv[1:]
root=Path(os.environ['MOCK_ROOT'])
with (root/'calls.jsonl').open('a') as f:f.write(json.dumps([name,args])+'\n')
if name=='scp':
    dest=args[-1].split(':',1)[1]
    stage=root/'stage';stage.mkdir(exist_ok=True)
    for source in args[1:-1]:
        shutil.copyfile(source,stage/(Path(source).name if dest.endswith('/') else Path(dest).name))
elif args[-1].startswith('umask '):
    print('/tmp/kproxy-deploy.fixture')
elif args[-1].startswith('sudo sh -s -- '):
    (root/'remote.sh').write_text(sys.stdin.read())
    sys.exit(int(os.environ.get('MOCK_REMOTE_EXIT','0')))
'''
        for tool in ("ssh", "scp"):
            p = self.tools / tool
            p.write_text(stub)
            p.chmod(0o755)
        self.env = {**os.environ, "PATH": str(self.tools) + os.pathsep + os.environ["PATH"],
                    "MOCK_ROOT": str(self.path), "BINARY": str(self.binary),
                    "HOST": "edge.test", "APP": "/data/srv/apps/kproxy.service",
                    "TARGET": "x86_64-unknown-freebsd"}

    def run_deploy(self, **env):
        return subprocess.run(["sh", "scripts/deploy.sh"], cwd=ROOT, env={**self.env, **env}, capture_output=True, text=True)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_rejects_foreign_binary_before_connecting(self):
        self.binary.write_bytes(b"Mach-O executable placeholder")
        result = self.run_deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refusing to deploy", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_missing_host_is_rejected_before_connecting(self):
        result = self.run_deploy(HOST="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Set HOST", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_make_deploy_requires_host_and_app(self):
        for override in ("HOST=", "APP="):
            result = subprocess.run(["make", "-n", "deploy", override], cwd=ROOT, env=self.env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(override[:-1] + " is not set", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_architecture_mismatch_is_rejected_before_connecting(self):
        result = self.run_deploy(TARGET="aarch64-unknown-freebsd")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_binary_and_launcher_remain_distinct_and_paths_are_quoted(self):
        app = "/data/srv/apps/kproxy special's.service"
        result = self.run_deploy(APP=app)
        self.assertEqual(result.returncode, 0, result.stderr)
        stage = self.path / "stage"
        self.assertEqual((stage / "kproxy.bin").read_bytes(), self.binary.read_bytes())
        self.assertEqual((stage / "kproxy").read_bytes(), (ROOT / "rc.d/kproxy").read_bytes())
        self.assertEqual(sorted(p.name for p in stage.iterdir()), ["ansible.yaml", "kproxy", "kproxy.bin"])
        command = next(args[-1] for name, args in self.calls() if name == "ssh" and args[-1].startswith("sudo "))
        self.assertEqual(shlex.split(command), ["sudo", "sh", "-s", "--", "/tmp/kproxy-deploy.fixture", app, "amd64"])
        self.assertTrue(self.calls()[-1][1][-1].startswith("rm -rf -- "))

    def test_remote_failure_propagates_and_cleans_staging(self):
        result = self.run_deploy(MOCK_REMOTE_EXIT="23")
        self.assertEqual(result.returncode, 23)
        self.assertTrue(self.calls()[-1][1][-1].startswith("rm -rf -- "))

    def test_make_parallel_deploy_builds_before_recursive_upload_target(self):
        result = subprocess.run(["make", "-n", "-j4", "deploy"], cwd=ROOT, env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(result.stdout.index("scripts/build-freebsd.sh"), result.stdout.index("scripts/deploy.sh"))
        self.assertEqual(self.calls(), [])
