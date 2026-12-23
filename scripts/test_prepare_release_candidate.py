import copy
import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from prepare_release_candidate import (JOBS, REPO_ID, WORKFLOW, WORKFLOW_ID,
                                       validate_run, validate_jobs, validate_artifact, verify_zip)

SHA = "1" * 40
RUN = {"id": 100, "run_attempt": 1, "head_sha": SHA, "head_branch": "main",
       "event": "push", "path": WORKFLOW, "workflow_id": WORKFLOW_ID,
       "repository": {"id": REPO_ID}, "head_repository": {"id": REPO_ID},
       "status": "completed", "conclusion": "success"}
J = {"total_count": len(JOBS), "jobs": [
    {"name": name, "status": "completed", "conclusion": "success"} for name in JOBS]}
A = {"id": 200, "name": "unsigned-release-candidate", "size_in_bytes": 100,
     "digest": "sha256:" + "a" * 64, "expired": False, "workflow_run":
     {"id": 100, "head_sha": SHA, "head_branch": "main",
      "repository_id": REPO_ID, "head_repository_id": REPO_ID}}


class CandidatePolicyTest(unittest.TestCase):
    def test_exact_main_run(self):
        validate_run(RUN, SHA)
        for key, value in [("event", "pull_request"), ("head_branch", "other"),
                           ("head_sha", "2" * 40), ("conclusion", "failure"),
                           ("status", "in_progress"), ("workflow_id", 9),
                           ("head_repository", {"id": 9}), ("path", "other.yml")]:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    validate_run(dict(RUN, **{key: value}), SHA)

    def test_missing_skipped_and_failed_jobs(self):
        validate_jobs(J)
        for status in ("failure", "skipped", "cancelled", None):
            j = copy.deepcopy(J)
            j["jobs"][0]["conclusion"] = status
            with self.assertRaises(ValueError):
                validate_jobs(j)
        with self.assertRaises(ValueError):
            validate_jobs({"total_count": 3, "jobs": J["jobs"][:3]})

    def test_artifact_binding(self):
        def payload(a):
            return {"total_count": 1, "artifacts": [a]}
        self.assertEqual(validate_artifact(payload(A), RUN, SHA), A)
        for key, value in [("expired", True), ("digest", None), ("size_in_bytes", 0),
                           ("workflow_run", dict(A["workflow_run"], head_sha="2" * 40)),
                           ("workflow_run", dict(A["workflow_run"], id=999))]:
            with self.assertRaises(ValueError):
                validate_artifact(payload(dict(A, **{key: value})), RUN, SHA)
        with self.assertRaises(ValueError):
            validate_artifact({"total_count": 2, "artifacts": [A, A]}, RUN, SHA)

    def test_zip_digest_and_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test.zip"
            def write(name):
                with zipfile.ZipFile(p, "w") as z:
                    z.writestr(name, b"synthetic unsigned apk")
                return dict(A, size_in_bytes=p.stat().st_size,
                            digest="sha256:" + hashlib.sha256(p.read_bytes()).hexdigest())
            a = write("app-release-unsigned.apk")
            self.assertEqual(verify_zip(p, a), hashlib.sha256(b"synthetic unsigned apk").hexdigest())
            with self.assertRaises(ValueError):
                verify_zip(p, dict(a, digest="sha256:" + "0" * 64))
            with self.assertRaises(ValueError):
                verify_zip(p, write("../app-release-unsigned.apk"))


if __name__ == "__main__":
    unittest.main()
