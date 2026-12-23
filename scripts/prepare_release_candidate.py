#!/usr/bin/env python3
"""Read-only, fail-closed preparation of an Erlix Scanner release candidate.

Run from a separately reviewed local copy. No signing, installation, upload,
credential creation, or execution of downloaded source occurs here.
"""
import argparse
import base64
import hashlib
import json
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

REPO = "erlix-co/erlix-scanner"
REPO_ID = 1499811774
WORKFLOW_ID = 457096269
WORKFLOW = ".github/workflows/android.yml"
# Updating these pins requires separately reviewing the changed CI tooling.
PINS = {
    WORKFLOW: "c22bb4b1d8fa6eebf0c0741df1beb5cb42c0cec3",
    ".github/workflows/security.yml": "e1d75b130d88c45cb9ea93f1bbd39b4a8bf79ac7",
    "scripts/sign_candidate.sh": "d8359d47acb0afd261579c73f2b9f6a3720c1e44",
    "scripts/make_release.py": "fc6ccc96a00376a2966efb746c097c6215907dd2",
    "scripts/scan_maven_osv.py": "9d4e9ef3102afa894dd0596fd482997891fad666",
}
JOBS = {"verify", "security-gate / secret-scan",
        "security-gate / dependency-scan", "emulator"}
MAX_ZIP = 160 * 1024 * 1024
MAX_APK = 150 * 1024 * 1024


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def api(path):
    # gh handles authentication locally; credentials are never requested or printed.
    r = subprocess.run(["gh", "api", "--hostname", "github.com", "--method", "GET",
                        f"repos/{REPO}/{path}"], capture_output=True, check=True, timeout=60)
    return json.loads(r.stdout)


def current_sha(api_get):
    sha = api_get("branches/main")["commit"]["sha"]
    require(re.fullmatch(r"[a-f0-9]{40}", sha), "Invalid main SHA")
    return sha


def get_file(api_get, path, sha):
    result = api_get(f"contents/{path}?ref={sha}")
    require(result.get("encoding") == "base64" and result.get("type") == "file",
            "Unexpected repository file")
    raw = base64.b64decode(result["content"])
    blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    require(blob == result["sha"], "Repository file digest mismatch")
    return blob, raw


def validate_run(run, sha):
    require(run.get("head_sha") == sha and run.get("head_branch") == "main"
            and run.get("event") == "push" and run.get("path") == WORKFLOW
            and run.get("workflow_id") == WORKFLOW_ID
            and run.get("repository", {}).get("id") == REPO_ID
            and run.get("head_repository", {}).get("id") == REPO_ID
            and run.get("status") == "completed" and run.get("conclusion") == "success",
            "Not a successful main workflow run for the approved commit")
    require(type(run.get("id")) is int and run["id"] > 0
            and type(run.get("run_attempt")) is int and run["run_attempt"] > 0,
            "Invalid run identifier")


def validate_jobs(payload):
    jobs = payload["jobs"]
    require(payload["total_count"] == len(jobs) == len(JOBS)
            and {j["name"] for j in jobs} == JOBS
            and all(j["status"] == "completed" and j["conclusion"] == "success"
                    for j in jobs), "Required CI jobs did not all succeed")


def validate_artifact(payload, run, sha):
    require(payload["total_count"] == len(payload["artifacts"]), "Incomplete artifact list")
    matches = [a for a in payload["artifacts"] if a["name"] == "unsigned-release-candidate"]
    require(len(matches) == 1, "Missing or ambiguous release artifact")
    a = matches[0]
    meta = a.get("workflow_run") or {}
    require(meta.get("id") == run["id"] and meta.get("head_sha") == sha
            and meta.get("repository_id") == REPO_ID
            and meta.get("head_repository_id") == REPO_ID
            and meta.get("head_branch") == "main" and a.get("expired") is False,
            "Artifact does not belong to the approved main build")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", a.get("digest") or "")
            and type(a.get("size_in_bytes")) is int and 0 < a["size_in_bytes"] <= MAX_ZIP
            and type(a.get("id")) is int and a["id"] > 0,
            "Invalid artifact digest, size, or ID")
    return a


def verify_zip(path, artifact):
    require(path.stat().st_size == artifact["size_in_bytes"], "Artifact size mismatch")
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    require("sha256:" + digest == artifact["digest"], "Artifact SHA-256 mismatch")
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        require(len(entries) == 1 and entries[0].filename == "app-release-unsigned.apk"
                and 0 < entries[0].file_size <= MAX_APK
                and not (entries[0].flag_bits & 1), "Unexpected artifact ZIP contents")
        # No extraction or execution; bound the decompressed bytes and verify CRC.
        total = 0
        md = hashlib.sha256()
        with z.open(entries[0]) as apk:
            while chunk := apk.read(1024 * 1024):
                total += len(chunk)
                require(total <= entries[0].file_size <= MAX_APK, "APK too large")
                md.update(chunk)
        require(total == entries[0].file_size, "APK size mismatch")
    return md.hexdigest()


def prepare(sha, run_id, output, api_get=api, download=None):
    require(re.fullmatch(r"[a-f0-9]{40}", sha), "Supply an exact approved commit SHA")
    require(type(run_id) is int and run_id > 0, "Invalid run ID")
    require(current_sha(api_get) == sha, "Approved commit is not current main")
    for path, pin in PINS.items():
        require(get_file(api_get, path, sha)[0] == pin, "CI policy changed: " + path)
    _, gradle = get_file(api_get, "app/build.gradle.kts", sha)
    code = int(re.search(rb'\bversionCode\s*=\s*(\d+)', gradle).group(1))
    version = re.search(rb'\bversionName\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', gradle).group(1).decode()
    require(0 < code <= 2147483647, "Invalid Android version code")
    run = api_get(f"actions/runs/{run_id}")
    validate_run(run, sha)
    require(run["id"] == run_id, "Run ID mismatch")
    validate_jobs(api_get(f"actions/runs/{run_id}/attempts/{run['run_attempt']}/jobs?per_page=100"))
    a = validate_artifact(api_get(f"actions/runs/{run_id}/artifacts?per_page=100"), run, sha)
    require(not output.exists(), "Use a new output directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        z = Path(tmp) / "unsigned-release-candidate.zip"
        if download is None:
            with z.open("xb") as f:
                subprocess.run(["gh", "api", "--hostname", "github.com", "--method", "GET",
                                f"repos/{REPO}/actions/artifacts/{a['id']}/zip"],
                               stdout=f, check=True, timeout=180)
        else:
            download(a, z)
        apk_sha = verify_zip(z, a)
        require(current_sha(api_get) == sha, "Main changed during preparation")
        # Revalidate the exact attempt and artifact after transfer.
        again = api_get(f"actions/runs/{run_id}")
        validate_run(again, sha)
        require(again["run_attempt"] == run["run_attempt"], "CI attempt changed")
        a2 = validate_artifact(api_get(f"actions/runs/{run_id}/artifacts?per_page=100"), again, sha)
        require(all(a2[k] == a[k] for k in ("id", "digest", "size_in_bytes")), "Artifact changed")
        report = {"repository": REPO, "commit": sha, "run_id": run_id,
                  "run_attempt": run["run_attempt"], "artifact_id": a["id"],
                  "artifact_sha256": a["digest"].split(":")[1], "unsigned_apk_sha256": apk_sha,
                  "version": version, "versionCode": code,
                  "state": "UNSIGNED_NOT_APPROVED_FOR_PUBLICATION"}
        (Path(tmp) / "candidate.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        output.mkdir()
        z.rename(output / z.name)
        (Path(tmp) / "candidate.json").rename(output / "candidate.json")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="Exact independently approved current main SHA")
    parser.add_argument("--run", required=True, type=int, help="Successful main push run ID")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = prepare(args.commit, args.run, args.output)
        print(json.dumps(report, indent=2))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError,
            zipfile.BadZipFile) as exc:
        # Never echo gh subprocess output or credentials.
        parser.exit(1, f"Candidate preparation stopped: {type(exc).__name__}\n")


if __name__ == "__main__":
    main()
