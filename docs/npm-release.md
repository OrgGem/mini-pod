# npm release procedure

As checked on **2026-11-30**, GitHub v0.1.3 and all six npm packages are
published; every npm `latest` tag is 0.1.3. Trusted publisher configuration
resolved the original publish failure. See [status and workflow links](status.md).
Bootstrap steps below apply only to package names that do not yet exist;
do not republish an immutable version or assume GitHub publication updates npm.

The npm distribution contains `sandbox-cli` and `sandboxd`. QEMU and the signed guest runtime bundle are installed separately. The build produces a main package and five optional platform packages:

| npm package | Rust target |
| --- | --- |
| `@orggem/mini-pod-win32-x64` | `x86_64-pc-windows-msvc` |
| `@orggem/mini-pod-linux-x64` | `x86_64-unknown-linux-gnu` |
| `@orggem/mini-pod-linux-arm64` | `aarch64-unknown-linux-gnu` |
| `@orggem/mini-pod-darwin-x64` | `x86_64-apple-darwin` |
| `@orggem/mini-pod-darwin-arm64` | `aarch64-apple-darwin` |

Linux binaries require glibc and may require a sufficiently recent distribution; musl/Alpine is not supported. Windows ARM64 is out of scope. The supported platform list describes build targets, not independently verified runtime compatibility.

## Prepare publishing and bootstrap missing packages

1. Confirm that the publisher controls the npm `@orggem` scope and all six package names, or change the scope consistently in the package manifest and launcher before publishing. GitHub and npm organizations are separate.
2. Match `npm/package.json`'s version with `workspace.package.version` in `Cargo.toml`. The workflow checks that they match. Prerelease tags such as `v0.1.0-rc.1` are accepted for `0.1.0`; the tag sets the exact npm version.
3. Run the existing **Release Binaries** workflow manually with a unique prerelease `version`, for example `v0.1.0-bootstrap.1`. Download the `npm-main` and all five `npm-platform-*` workflow artifacts, each containing an npm tarball. A manual run defaults to `<workspace version>-dev` if no version is given.
4. If the packages do not exist yet, bootstrap them using an npm account authorized for the scope. From the directory containing the downloaded tarballs, publish every platform tarball first, then the main tarball, for example:

   ```sh
   npm login
   npm publish ./orggem-mini-pod-win32-x64-0.1.0-bootstrap.1.tgz --access public --tag next
   # Repeat for the four other platform tarballs, then:
   npm publish ./orggem-mini-pod-0.1.0-bootstrap.1.tgz --access public --tag next
   ```

   Each npm version is immutable; use a new prerelease version if republishing is needed. Do not publish the main package until all five matching platform packages are available.
5. In the npm settings for **each** of the six packages, configure GitHub Actions as a trusted publisher: GitHub owner `OrgGem`, repository `mini-pod`, workflow filename `release.yml`, and permission for direct `npm publish`. Follow [npm's trusted publishing instructions](https://docs.npmjs.com/trusted-publishers/); new connections expire if their first publish is not completed within npm's stated validation window.
6. In the GitHub repository's Actions variables, set `NPM_PUBLISH_ENABLED` to `true`. This explicitly enables publishing on future `v*` tag runs; manual runs only build artifacts. No npm token is needed by the workflow.

## Publish subsequent releases

Update the workspace, desktop and npm manifest versions together with both Cargo
lockfiles, then push the matching version tag. The release workflow builds the
desktop console for each host archive and uploads npm artifacts. It publishes
platform packages first, then the main package. Stable versions use npm's
`latest` dist-tag and prereleases use `next`.

If publishing stops partway, some package versions may already exist while the main package was not published. Inspect npm and the artifacts before recovery; an existing version cannot be overwritten. Publish only the missing, matching tarballs with appropriate authorization, or release a new version. Never publish the main package without all five matching platform packages.

To verify an already published version, install it in a clean environment for each supported platform and run `sandbox-cli --help` and `sandboxd --help`; a complete sandbox also requires separately installed QEMU and a verified guest bundle.

## v0.1.3 recovery checkpoint (2026-11-29)

The original [publish job](https://github.com/OrgGem/mini-pod/actions/runs/46235715661/job/141261882333)
failed with `E404` on its first package, `@orggem/mini-pod-win32-x64@0.1.3`.
Node 24.22.3, npm 11.19.1, a GitHub-hosted runner and `id-token: write` were
already present. Authenticated inspection found no trusted publisher
connection on any of the six npm packages. After the owner configured all
six connections, [attempt 2](https://github.com/OrgGem/mini-pod/actions/runs/46235715661/attempts/2)
published every platform package, followed by the main package, successfully.
Each package received a signed GitHub Actions provenance statement.

The connections use owner `OrgGem`, repository `mini-pod`, workflow filename
`release.yml`, direct `npm publish` permission and no environment restriction
(the job specifies no environment). No long-lived npm token was introduced.
Follow [npm's trusted publisher rules](https://docs.npmjs.com/trusted-publishers/)
when setting up another package. The CLI attempts OIDC before token fallback;
the placeholder `NODE_AUTH_TOKEN` from `setup-node` was not the cause.

Recovery reran only the failed job and preserved tag `v0.1.3` at
`2b174769fd9525bf949167e2c4972a8906007af2`. All six original artifact ZIP digests
and tarball metadata were verified before retrying. Windows tarball SHA-1
was `5dd686407e5e76162829943adacfb8583b3243bc`, matching both publish attempts.
The existing artifacts were reused without rebuilding from the moving main
branch or replacing the tag.

For future recovery, recheck registry versions immediately before retrying.
If none exists and the trust configuration is repaired, rerun only the failed
job in the original release run. If any version exists, compare its
`dist.integrity` against the original tarball and publish only missing
packages; the current job is not resumable after partial publication. Publish
the main package last. Registry metadata may lag successful publication;
wait and recheck rather than attempting to republish an immutable version.

### Verification after recovery (2026-11-30)

- All six registry records expose version/latest `0.1.3` and provenance
  attestations. Both `dist.integrity` (SHA-512) and `dist.shasum` (SHA-1)
  match the original workflow tarballs; downloading all six tarballs and
  hashing their bytes independently confirmed the SHA-512 values.
- The main package's five optional dependencies are exactly `0.1.3`, and
  each package's repository metadata matches `OrgGem/mini-pod`.
- Installing `@orggem/mini-pod@0.1.3` from the public registry into a fresh
  Windows directory and npm cache passed `sandbox-cli --help` and
  `sandboxd --help`. Installed main/Windows package files match the original
  tarballs byte for byte. Installation used `--ignore-scripts`; these packages
  do not require install hooks.
- The artifact README retains its historical distribution status text from
  build time. The current repository documentation records the completed
  publication; immutable v0.1.3 tarballs were not repacked to edit prose.
- No new Linux/macOS execution test, live QEMU test or full Rust workspace
  test was run for this publication recovery. The existing release binaries
  were reused, and source changes made after the release tag are not in v0.1.3.
