# Scanner distribution automation — approved cloud-signing policy

Private `erlix-co/erlix-scanner` continues to build **unsigned** APKs and run
the Android emulator, lint, unit and security checks. The production key is
never stored in that private repository or made available to PRs.

This public distribution repository has active main and tag rulesets. Use a
reviewed PR to change release-request.json on protected main; signing is
triggered only by such a main push or explicit dispatch on main. The initial
request is disabled. A request binds the exact private main SHA, workflow run,
artifact ID and SHA-256, version/code and release notes. The controller checks
the pinned CI definitions, all four required successful jobs, the artifact
digest and manifest. CI success does not replace physical-device testing for
camera/data changes. Choose publish only after applicable release checks are
complete. In test mode a disposable key is used and nothing is published.

## One-time setup (owner only; free public-repository environment)

1. Review and merge this PR after Site security checks. Keep release-request
   disabled while commissioning. Verify the main/tag rulesets and immutable
   releases remain active. Keep verified offline encrypted key backups.
2. In this repository's Settings → Environments create
   **scanner-release-signing**. Restrict its deployment branches to **main**
   (selected branches/tags, branch main only, no tags). Verify the restriction
   before adding any secret. Do not configure production credentials in any
   other environment or repository. Keep account 2FA enabled.
3. Create a fine-grained GitHub access token with repository access **only**
   to the PRIVATE erlix-scanner source repository, permission Actions Read and
   Contents Read (metadata read automatically); set expiration/rotation. No
   write, administration, other repository, or organization permissions. Put
   it into that environment as SCANNER_SOURCE_READ_TOKEN. The distribution
   repository's own ephemeral GITHUB_TOKEN publishes its own releases; no
   persistent release-write token is needed.
4. Send a reviewed test request using the current main build, run and artifact
   data. It requires the read token but cannot consume production key secrets.
   Confirm disposable signing, certificate checks, cleanup and absence of a
   public release. The test APK is not uploaded.
5. Only after the test passes, add environment secrets
   SCANNER_SIGNING_P12_B64 (the base64 of the original encrypted PKCS12) and
   SCANNER_SIGNING_PASSWORD (original password), using the authenticated local
   GitHub CLI or GitHub's HTTPS UI. Never put the key/password in a commit,
   chat, shell history, artifact, or log. Verify backups still work. Alias is
   fixed to erlix-scanner. No new key or signer rotation.
6. Review a release request with mode publish after verification. Main push
   runs signing and distribution automatically: ephemeral read-only signing
   job, independent signature/hash checks in the write-limited publishing job,
   draft upload, exact asset checksum confirmation, immutable publication.
   The app's existing update feed requires no change. Never delete or replace
   an immutable release.

Request example (illustrative structure, not a real release):
```json
{"mode":"test","commit":"<40-character SHA>","run_id":123,"artifact_id":456,"artifact_sha256":"<64-character SHA256>","version":"1.1.5","versionCode":7,"changes":"Reviewed release notes"}
```

The account owner must still protect GitHub access. Environment secrets are
decrypted into an ephemeral signing runner, not hardware-isolated. A
compromised privileged distribution account/workflow may misuse the key.
Separate repositories and protected branches reduce but do not eliminate
this risk. Do not put source content or private signing material in public
requests. Public request hashes and version metadata are intentionally public.
The initial deployment has no secrets and cannot publish an APK. If a draft
upload fails, inspect it; do not overwrite automatically. An expired reader
token or changed CI pins stops the flow until reviewed and corrected.
