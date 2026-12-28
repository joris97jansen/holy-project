#!/usr/bin/env python3
"""Recover the pinned controller and inspect a disposable retained attempt."""

from contextlib import redirect_stdout
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
LEGACY = "949bea786f459adcabdd07449a67e59b1073c1d4"
PROGRAMS = ("holy-hs5.py", "hs5_runtime.py", "hs5_publication.py", "workflow_v2.py")


def snapshot(*directories):
    return {
        path: (path.stat().st_mode, path.stat().st_mtime_ns if path.is_file() else None,
               sha256(path.read_bytes()).hexdigest() if path.is_file() else None)
        for directory in directories for path in (directory, *directory.rglob("*"))
        # Inspect may take a temporary bounded resource claim and rewrite this file.
        if path != directories[0] / ".admission"
    }


class LegacyRecovery(unittest.TestCase):
    def test_controller_inspects_retained_attempt_read_only(self):
        with tempfile.TemporaryDirectory(prefix="holy-legacy-recovery-") as temporary:
            release = Path(temporary).resolve()
            archive = subprocess.check_output([
                "git", "archive", LEGACY, "holy", "workflow", "inventory/target.example.json",
                "scripts/test-hs5.py", *(f"scripts/{name}" for name in PROGRAMS),
            ], cwd=ROOT)
            with tarfile.open(fileobj=io.BytesIO(archive)) as stream:
                stream.extractall(release, filter="data")
            with patch.object(sys, "path", [str(release / "scripts"), *sys.path]):
                self.inspect(release)

    def inspect(self, release):
        fixture = runpy.run_path(str(release / "scripts/test-hs5.py"))
        case = fixture["HS5Tests"]()
        self.addCleanup(case.doCleanups)
        case.setUp()
        host, number = case.host, case.number
        case.delegated(case.proposal(), case.review())
        with patch.object(host, "start_planned"):
            host.poll()
        retained = case.current()
        self.assertEqual(retained["status"], "plan-approved")
        self.assertEqual(list(host.workspace.iterdir()), [])
        fixture["hs"].workflow.verify_decisions(retained, host.record_answers(retained))
        active = host.workflow_config()
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={active["source"]: active["revision"]})

        controller = runpy.run_path(str(release / "holy"))
        local = controller["local_config"]()
        for key in ("source", "files", "programs"):
            self.assertEqual(local[key], active[key], key)
        self.assertEqual(set(local["programs"]), set(PROGRAMS))

        def ssh(argv, **kwargs):
            self.assertEqual(argv, [
                "ssh", "-F", str(controller["ADMIN"] / "ssh_config"), "-o", "BatchMode=yes",
                "holy-admin", f"sudo -n /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py inspect {number}",
            ])
            self.assertEqual(kwargs["input"], "")
            response = io.StringIO()
            with redirect_stdout(response):
                fixture["hs"].show(host, SimpleNamespace(action="inspect", issue=number))
            return subprocess.CompletedProcess(argv, 0, stdout=response.getvalue())

        directories = (host.ledger.path, host.ledger.anchor, host.home)
        admission = host.ledger.path / ".admission"
        claims_before = json.loads(admission.read_bytes())
        before = snapshot(*directories)
        output = io.StringIO()
        with (patch.object(sys, "argv", [str(release / "holy"), "inspect", str(number)]),
              patch.object(subprocess, "run", side_effect=ssh) as transport,
              redirect_stdout(output)):
            controller["main"]()
        transport.assert_called_once()
        result = json.loads(output.getvalue())
        row, = result["attempts"]
        self.assertEqual((result["issue"], result["status"], row["id"], row["bound_configuration"]),
                         (number, "plan-approved", retained["id"], active["revision"]))
        self.assertTrue(result["authorized"])
        self.assertFalse(row["pending"])
        self.assertEqual(json.loads(admission.read_bytes()), claims_before)
        after = snapshot(*directories)
        changed = sorted(path.relative_to(case.root) for path in before.keys() | after.keys()
                         if before.get(path) != after.get(path))
        self.assertEqual(changed, [])
        print(f"\nRecovered {LEGACY}. Issue {number}, {result['status']}. "
              "Ledger, generation anchor, evidence and fixture engineering files match before and after.")


if __name__ == "__main__":
    unittest.main()
