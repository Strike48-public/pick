# Release Signing

How Pick release binaries are signed, and the one-time setup the release
workflow needs. Tracking issue: #281.

| Platform | What happens on a release | Where |
|----------|----------------------------------|-------|
| macOS (desktop + headless) | Signed with the Strike48 Developer ID, hardened runtime, notarized by Apple, then checked with Gatekeeper's own notarization test | `scripts/macos-sign-notarize.sh` |
| Windows (desktop) | Signed with Azure Trusted Signing | `release.yml`, `build-desktop-windows` |
| All assets | SHA-256 checksums, plus a Sigstore-signed build provenance attestation for every asset except `SHA256SUMS.txt` itself | `release.yml`, `release` job |

A release (by default, `macos_signing=true`) signs the macOS binaries. If a
required secret is missing, or Apple rejects the binary, the release fails
instead of publishing an unsigned build. Unchecking `macos_signing` produces an
unsigned test build with no access to the key; it is published as a prerelease
and its notes say it is unsigned.

## Who can release

A release that can use the Apple signing key happens only as a deliberate
manual action by a named person. Nothing automated can start one.

1. **Manual start only.** `release.yml` has a single trigger,
   `workflow_dispatch` (Actions, Release, Run workflow, on `main`). Pushing a
   `v*` tag no longer cuts a release; the release workflow creates the
   `v<version>` tag itself when it publishes. (A pushed `v*` tag still runs
   the unsigned `docker-multiarch.yml` and `helm-publish.yml` tag paths, which
   read no Apple secret.)
2. **Named people.** The first job, `release-gate`, fails unless the person
   who started the run (`github.actor`) and the person who started this
   attempt (`github.triggering_actor`, which differs on a re-run) are both
   listed in [`.github/release-approvers`](../.github/release-approvers), read
   from `main`. The signing jobs repeat that check, because re-running a
   failed job alone skips `release-gate`.
3. **Approval click.** The Apple credentials are secrets of the
   `apple-signing` GitHub Environment, not repository or organization
   secrets. Only the macOS jobs of a signed run name that environment, so a
   signed run pauses until one of its required reviewers (the same people)
   approves it under the run's "Review deployments" button. With "prevent
   self-review" on (the default), the person who started the run cannot
   approve it, so a signed release takes two people. The environment accepts
   only `main` and administrators cannot bypass it.
4. **Fail closed.** Before any build starts, `release-gate` (read-only, no
   secrets) checks through the API that `apple-signing` exists and has required reviewers (all on the
   list), no admin bypass and a `main`-only deployment policy. GitHub would
   otherwise create a missing environment, unprotected, the first time a job
   named it, so merging this before the environment exists blocks releases
   instead. The next job, `apple-secret-scope`, fails if any Apple secret
   name is readable outside the environment: it has no environment, so a
   non-empty value there means a repository or organization secret of that
   name exists and every workflow could read it. Each failure is a named
   error (`E_NOT_DISPATCH`, `E_ACTOR_NOT_LISTED`, `E_SIGNING_REF`,
   `E_BAD_VERSION`, `E_ENV_MISSING`, `E_ENV_UNREADABLE`,
   `E_ENV_UNPROTECTED`, `E_AMBIENT_SECRET`, ...), following the release-to-zot
   v2 gate in Strike48/iac-software-delivery. The gate also writes the
   version, commit, signing flag and who started the run to the run summary,
   which is what the reviewer approves.
5. **One at a time.** `concurrency: release` queues a second release behind
   one that is running or waiting for approval.

To add or remove a person: change `.github/release-approvers` in a pull
request (CODEOWNERS routes it to the current approvers), merge it, then have a
repository admin run `scripts/release/setup-apple-signing-environment.sh
--apply` (without `--apply` it only prints the payload) so the environment's
reviewers match. Until both agree, `release-gate` fails.
`scripts/release/release-gate.test.sh` (CI job "Release gate self-test") pins
the gate's checks and the workflow's shape.

## One-time Apple setup

Steps 1 and 2 need the Strike48 Apple Developer **Account Holder**; Apple
restricts creating Developer ID certificates to that role. Step 4 needs admin
on the repository (and an org admin, to unshare any organization secret).

1. **Developer ID Application certificate.**
   - In Keychain Access, use Certificate Assistant, "Request a Certificate From
     a Certificate Authority", saved to disk.
   - On developer.apple.com, under Certificates, add a **Developer ID
     Application** certificate (not Apple Development and not Developer ID
     Installer), upload the request, and download the `.cer`.
   - Double-click the `.cer` to install it, then export the certificate *with
     its private key* from Keychain Access as a `.p12` with a strong password.
2. **App Store Connect API key** for notarization. In App Store Connect, under
   Users and Access, Integrations, App Store Connect API, generate a Team Key
   with the Developer role. Download the `.p8` (Apple offers it only once) and
   note the Key ID and the Issuer ID shown on that page.
3. **Team ID.** Shown under Membership details on developer.apple.com.
4. **Environment and secrets.** Run
   `scripts/release/setup-apple-signing-environment.sh --apply` (repository
   admin; without `--apply` it is a dry run) to create the `apple-signing`
   environment; it prints the commands below for
   whatever is still missing. Set these as secrets of that environment only,
   never as repository or organization secrets (the release gate fails if one
   is readable outside the environment):

   | Secret | Value |
   |--------|-------|
   | `APPLE_CERTIFICATE_P12` | `base64 -i developer-id.p12` output |
   | `APPLE_CERTIFICATE_PASSWORD` | the `.p12` export password |
   | `APPLE_TEAM_ID` | the 10-character Team ID |
   | `APPLE_API_KEY_P8` | the full contents of the `.p8` file |
   | `APPLE_API_KEY_ID` | the API Key ID |
   | `APPLE_API_ISSUER_ID` | the API Issuer ID |

   ```bash
   base64 -i developer-id.p12 | gh secret set APPLE_CERTIFICATE_P12 --env apple-signing -R Strike48-public/pick
   gh secret set APPLE_API_KEY_P8 --env apple-signing -R Strike48-public/pick < AuthKey_XXXXXXXXXX.p8
   gh secret set APPLE_TEAM_ID --env apple-signing -R Strike48-public/pick   # prompts for the value
   ```

   Delete the local `.p12` and `.p8` afterwards, and keep the originals in the
   team password manager. The older `APPLE_ID` and `APPLE_APP_PASSWORD` secrets
   are no longer read; delete the repository copy
   (`gh secret delete APPLE_APP_PASSWORD -R Strike48-public/pick`) and have an
   org admin stop sharing any organization `APPLE_*` secret with this
   repository.

The signing identity is looked up from the certificate by Team ID, so the
legal entity name in the certificate never has to match anything in the
workflow.

## Checking a release

```bash
# Built by this repository's release workflow, from the expected ref?
# The attestation records the ref the release run started from: the branch
# it was dispatched on (refs/heads/main), or the tag for releases cut by a tag
# push before tag pushes stopped cutting releases (refs/tags/v0.1.12). The
# release notes print the exact --source-ref for that release. --repo alone
# accepts any workflow run in the repository.
gh attestation verify pick-macos-aarch64.tar.gz --repo Strike48-public/pick \
    --signer-workflow Strike48-public/pick/.github/workflows/release.yml \
    --source-ref refs/heads/main

# Signed by Strike48 and notarized?
tar -xzf pick-macos-aarch64.tar.gz
codesign -dv --verbose=2 pentest-connector 2>&1 | grep -E 'Authority|TeamIdentifier'
codesign --verify --strict --check-notarization -R='notarized' pentest-connector
```

## Known limits

- **What the gate does not cover.** Repository and organization admins can
  still change the environment, its secrets, the rulesets and (through a
  reviewed pull request) the workflows; that is governed by the `main`
  ruleset and CODEOWNERS, not by this workflow. The CODEOWNERS entries are
  advisory unless the ruleset requires code-owner review. Once a reviewer
  approves a run, its macOS jobs run the code of the dispatched commit on
  `main`, so the approval is the point to check what is being released.

- **No stapled ticket.** The macOS assets are bare executables in a `.tar.gz`,
  and Apple cannot staple a notarization ticket to a bare executable. On first
  launch Gatekeeper fetches the ticket online, so a host with no route to Apple
  can still block a binary downloaded through a browser. Shipping a `.pkg` or
  `.dmg` would allow stapling.
- **Certificate lifetime.** A Developer ID certificate is valid for up to five
  years, but no later than its issuing intermediate (the current G2
  intermediate expires 2031-09-17), so read the expiry date off the issued
  certificate. Binaries signed before it expires stay valid because the
  signature is timestamped, but releases fail at the signing step once it
  lapses, so renew it ahead of time and update `APPLE_CERTIFICATE_P12`.
- **Self-test.** `scripts/macos-sign-notarize.test.sh` runs in the CI
  `check-macos` job and pins the fail-closed paths without any Apple secrets.
  The full sign-and-notarize path only runs on a release.
