"""Public distribution controller. Only reviewed main workflow may use secrets."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

from prepare_release_candidate import prepare, require

DIST = "erlix-co/erlix-scanner-releases"
SIGNER = "0bd2b7649ea9e0a506a811f6386eac2cbc7ffd694fae3973f4a99212d82ed227"
MAX_APK = 150 * 1024 * 1024


def load_request(path):
    r = json.loads(path.read_text(encoding="utf-8"))
    require(isinstance(r, dict), "Request must be an object")
    if r == {"mode": "disabled"}:
        return r
    require(set(r) == {"mode", "commit", "run_id", "artifact_id", "artifact_sha256",
                       "version", "versionCode", "changes"}
            and r["mode"] in ("test", "publish"), "Unrecognized request")
    require(isinstance(r["commit"], str) and re.fullmatch(r"[a-f0-9]{40}", r["commit"])
            and isinstance(r["artifact_sha256"], str)
            and re.fullmatch(r"[a-f0-9]{64}", r["artifact_sha256"])
            and isinstance(r["version"], str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", r["version"]),
            "Malformed release identifiers")
    require(all(type(r[k]) is int and r[k] > 0 for k in ("run_id", "artifact_id", "versionCode"))
            and r["versionCode"] <= 2147483647, "Invalid release numbers")
    require(isinstance(r["changes"], str) and 0 < len(r["changes"]) <= 3000,
            "Missing or excessive release notes")
    return r


def request_matches(r, c):
    require(c.get("state") == "UNSIGNED_NOT_APPROVED_FOR_PUBLICATION"
            and all(c.get(k) == r[k] for k in ("commit", "run_id", "artifact_id", "artifact_sha256", "version", "versionCode")),
            "Candidate differs from the reviewed release request")


def ver(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value), "Invalid version")
    return tuple(map(int, value.split(".")))


def increasing(r, previous):
    require(type(previous["versionCode"]) is int and r["versionCode"] > previous["versionCode"]
            and ver(r["version"]) > ver(previous["version"]), "Refusing downgrade or repeated release")


def sha_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def validate_badging(text, r):
    lines = text.splitlines()
    package = [line for line in lines if line.startswith("package: ")]
    require(len(package) == 1, "Missing package")
    fields = dict(re.findall(r"(\w+)='([^']*)'", package[0]))
    min_sdks = [line.removeprefix("sdkVersion:'").removesuffix("'")
                for line in lines if re.fullmatch(r"sdkVersion:'[0-9]+'", line)]
    require(fields.get("name") == "net.erlix.scanner" and fields.get("versionName") == r["version"]
            and fields.get("versionCode") == str(r["versionCode"])
            and len(min_sdks) == 1 and int(min_sdks[0]) >= 28
            and not any(l.startswith("application-debuggable") for l in lines), "Unexpected APK manifest")


def validate_signer(text, test=False):
    certs = re.findall(r"^Signer #[0-9]+ certificate SHA-256 digest: ([a-fA-F0-9]{64})$", text, re.M)
    # The scanner's manifest is pinned to minSdk 28. apksigner therefore emits
    # the stronger v3 block and may omit v2, which only protects pre-28 devices.
    require(len(certs) == 1 and re.search(r"^Verified using v3 scheme.*: true$", text, re.M)
            and (certs[0].lower() != SIGNER if test else certs[0].lower() == SIGNER), "Unexpected APK signer")


def manifest(r, apk, out):
    require(r["mode"] == "publish", "Test APK must not be published")
    name = f"ErlixScanner-{r['version']}.apk"
    require(0 < apk.stat().st_size <= MAX_APK, "APK too large")
    out.mkdir()
    dest = out / name
    shutil.copyfile(apk, dest)
    digest = sha_file(dest)
    data = {"version": r["version"], "versionCode": r["versionCode"],
            "url": f"https://github.com/{DIST}/releases/download/v{r['version']}/{name}",
            "sha256": digest, "size": dest.stat().st_size, "changes": r["changes"]}
    (out / (name + ".sha256")).write_text(f"{digest}  {name}\n", encoding="utf-8")
    (out / "update.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return data


def package_files(r, folder):
    name = f"ErlixScanner-{r['version']}.apk"
    files = [folder / p for p in (name, name + ".sha256", "update.json")]
    require(all(f.is_file() for f in files) and len(list(folder.iterdir())) == 3, "Unexpected release files")
    m = json.loads(files[2].read_text(encoding="utf-8"))
    require(m["version"] == r["version"] and m["versionCode"] == r["versionCode"]
            and m["url"] == f"https://github.com/{DIST}/releases/download/v{r['version']}/{name}"
            and m["changes"] == r["changes"] and m["size"] == files[0].stat().st_size
            and m["sha256"] == sha_file(files[0])
            and files[1].read_text() == f"{m['sha256']}  {name}\n", "Package mismatch")
    return files


def release_assets_match(release, files, tag):
    require(release.get("tag_name") == tag and release.get("prerelease") is False,
            "Unexpected release metadata")
    assets = release.get("assets", [])
    require(len(assets) == len(files) and {a["name"] for a in assets} == {f.name for f in files},
            "Unexpected release assets")
    for f in files:
        a = next(a for a in assets if a["name"] == f.name)
        require(a.get("size") == f.stat().st_size and a.get("digest") == "sha256:" + sha_file(f),
                "Uploaded asset digest differs")


def gh(*args):
    return subprocess.run(["gh", *args], check=True, capture_output=True, timeout=180).stdout


def check_previous_release(r):
    latest = json.loads(gh("api", f"repos/{DIST}/releases/latest"))
    require(latest.get("draft") is False and latest.get("prerelease") is False
            and latest.get("immutable") is True, "Previous release is not immutable stable")
    previous = json.loads(gh("release", "download", latest["tag_name"], "--repo", DIST,
                             "--pattern", "update.json", "--output", "-"))
    require(latest["tag_name"] == "v" + previous["version"], "Previous release manifest/tag mismatch")
    increasing(r, previous)


def publish(r, folder, distribution_sha):
    require(r["mode"] == "publish" and re.fullmatch(r"[a-f0-9]{40}", distribution_sha),
            "No publish authorization")
    files = package_files(r, folder)
    check_previous_release(r)
    require(json.loads(gh("api", f"repos/{DIST}/branches/main"))["commit"]["sha"] == distribution_sha,
            "Distribution main changed; re-review request")
    tag = "v" + r["version"]
    # gh fails if an existing release conflicts. Never overwrite or delete assets/tags.
    gh("release", "create", tag, "--repo", DIST, "--target", distribution_sha, "--draft",
       "--title", "Erlix Scanner " + r["version"], "--notes", r["changes"], *map(str, files))
    drafts = [x for x in json.loads(gh("api", f"repos/{DIST}/releases?per_page=100")) if x["tag_name"] == tag]
    require(len(drafts) == 1, "Cannot uniquely resolve draft")
    draft = drafts[0]
    require(draft.get("draft") is True, "Expected draft release")
    release_assets_match(draft, files, tag)
    require(json.loads(gh("api", f"repos/{DIST}/branches/main"))["commit"]["sha"] == distribution_sha,
            "Distribution main changed before publish; draft retained")
    gh("release", "edit", tag, "--repo", DIST, "--draft=false", "--latest")
    public = json.loads(gh("api", f"repos/{DIST}/releases/latest"))
    require(public.get("draft") is False and public.get("immutable") is True,
            "Published release is not confirmed immutable")
    release_assets_match(public, files, tag)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("command", choices=["prepare", "check-unsigned", "check-apk", "package", "check-previous", "verify-package", "publish"])
    p.add_argument("--request", type=Path, default=Path("release-request.json"))
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--sdk", type=Path)
    p.add_argument("--distribution-sha")
    args = p.parse_args()
    r = load_request(args.request)
    require(r["mode"] != "disabled", "No enabled request")
    if args.command == "prepare":
        c = prepare(r["commit"], r["run_id"], args.work / "candidate")
        request_matches(r, c)
        return
    if args.command == "check-previous":
        check_previous_release(r)
        return
    if args.command == "publish":
        publish(r, args.work, args.distribution_sha)
        return
    signed = (package_files(r, args.work)[0] if args.command == "verify-package" else
              args.work / ("aligned.apk" if args.command == "check-unsigned" else "signed.apk"))
    sdk = args.sdk / "build-tools/35.0.0"
    badging = subprocess.check_output([sdk / "aapt", "dump", "badging", signed], text=True)
    validate_badging(badging, r)
    if args.command == "check-unsigned":
        return
    validation = subprocess.check_output([sdk / "apksigner", "verify", "--verbose", "--print-certs", signed], text=True)
    validate_signer(validation, r["mode"] == "test")
    if args.command == "package":
        manifest(r, signed, args.work / "release")


if __name__ == "__main__":
    main()
