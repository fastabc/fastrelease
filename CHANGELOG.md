# Changelog

## [v0.2.1] - 2026-12-31

### Fixed

- Install Windows ZIP archives with the Windows system libarchive `tar.exe` when available, without requiring Info-ZIP in Git Bash. Retain exact archive SHA-256, single regular executable validation, version checks, and staged replacement; fall back to Info-ZIP on systems without native tar.
- Run the installer against a real Windows executable on a hosted Windows runner, including missing, duplicate, nonregular and tampered archives.

## [v0.2.0] - 2026-12-31

### Added

- Produce GitHub Actions module/floor matrices from frozen manifests and qualify an entire SDK cohort with one explicit, evidence-bound operation.
- Distinguish strict frozen candidates, staged published upstreams, source rehearsals, and published consumers. Report read-only source tidy and precisely reviewed API changes without rewriting manifests.
- Collect exact GitHub run and attempt metadata, check immutable asset inventories and release readiness, and distinguish an authenticated private origin from public dual-origin evidence.
- Plan and verify native artifact matrices, safe archives, checksums, optional SBOM/build information, frozen documentation links, installation versions and release notes.
- Verify Go module internal import boundaries, explicit role/build-tag package closures and required test execution evidence.

### Changed

- Require an independently pinned full-ref attestation per CI run and numbered, ordered steps in both offline and live evidence. Collection produces a draft. Live checks compare each complete step list.
- Build FastRelease archives in an empty directory and verify them with the shared artifact rules. Release retries compare metadata and existing asset bytes, fill only missing draft assets and read back the published set.

- Root SDK Release titles default to the bare version; independent CLI titles keep the CLI suffix.
- All project-specific builds, service tests, signing keys, GitHub write authority and native platform checks remain with the consumer. No real release mutations are performed by FastRelease.

### Fixed

- Freeze source before policy selection, reject conflicting selectors including `--target all`, and allow published SDK matrices to run before unrelated CLI tags exist.
- Reject external local replacements and incomplete Go module listings during prefetch. Use the same frozen dependency traversal for consumer verification and checksum evidence.
- Read release notes from the frozen CHANGELOG and ignore headings inside code fences.

- Retry transient public Go downloads per module with bounded attempts. External checksum evidence prefers direct VCS and falls back to the official Go proxy, with SumDB required on both routes. Exact published SDK provenance still requires both independent sources; integrity or trust failures fail closed. Warm the ordinary consumer cache from independently authenticated module ZIPs instead of repeating network downloads.

## [v0.1.5] - 2026-12-25

### Added

- Offline same-repository dependency resolution for `api-check` and `prefetch --base`: materialized baseline and candidate snapshots wire local `replace` directives for transitive same-repository dependencies without modifying source manifests or contacting external proxies.
- Concurrent module API checking (`--jobs N`, auto-bounded by default) and per-module result `status` reporting (`checked`, `unchanged`, `skipped_pin_only`, `new`).
- Lossless skipping of modules whose Go/assembly sources, manifests, and transitive same-repository closures are byte-for-byte identical to the baseline (`status: "unchanged"`), plus opt-in `--skip-pin-only` mode (reported as `scope: "frozen-public-go-api-native+skip-pin-only"`) for satellites whose only manifest change is a same-repository dependency pin bump when all upstream dependencies are checked in the same run.
- First-release handling (`status: "new"`) for SDK modules added since the baseline while still rejecting removed or path-changed published SDKs.

### Fixed

- Allow `api-check` and `prefetch --base` to inspect historical published tags created before same-commit `go.sum` checksum preparation without relaxing `check --strict` or `check --published`.
- Skip redundant baseline external prefetching when a module and its same-repository baseline dependencies retain the exact same Go floor and external requirements already prefetched for the candidate commit.
- Preserve the first root-cause worker error during concurrent `api-check` execution and propagate upstream incompatibility to any `skipped_pin_only` dependent in the JSON report.

### Scope and limitations

- Strict manifest checks, offline candidate qualification, and public verification remain unchanged. `--skip-pin-only` is opt-in and explicitly marked in report scope; use default lossless `api-check` for full transitive API diffs.

## [v0.1.4] - 2026-12-25

### Added

- Explicit external dependency checksum evidence via `prefetch --network --version VERSION --evidence-out FILE` and offline `candidate --evidence FILE --evidence-sha256 SHA256`. Evidence is bound to frozen source, policy, selected targets, and toolchain; it complements consumer graph checks without modifying producer manifests. Exact same-commit published verification can also consume matching external evidence while retaining independent public and direct-origin validation.
- Read-only `prepare-checksums --version VERSION` computes prospective canonical VCS go.sum additions in dependency order for unpublished same-commit release cohorts. Review and commit additions in the source project, then recompute; the report is not evidence of publication.

### Scope and limitations

- Existing strict checks and public verification remain mandatory. Evidence cannot override tracked hashes or supply same-repository checksums. No new dependencies or real release mutation commands are introduced.

## [v0.1.3] - 2026-12-25

### Added

- Root `get.sh` installs an explicitly selected platform archive from GitHub Releases without a Go toolchain or sudo. It requires an independently pinned archive SHA-256, validates a unique release manifest entry and the downloaded bytes before executing a version check, and stages the executable for atomic replacement in a caller-controlled directory.
- A root GitHub composite action wraps the same installer with exact version and digest inputs, exports `FASTRELEASE` and the installed `path`, and supports pinning the installer source by full Git commit SHA.
- Offline installer regression tests cover the six OS/architecture archive mappings, failed integrity and version checks, duplicate or nonregular members, unsafe destinations, preservation of existing installs, and composite-action success/failure outputs. These tests run in both CI and release validation without downloading a release.
- Bilingual installation guidance explains source builds, separate installer and archive pins, platform requirements, and migration from the previously published v0.1.2 archive.

### Scope and limitations

- The archive layout and six build targets are unchanged. Consumer repositories retain their existing release authority and native gates; FastRelease does not perform real publication mutations.
- Linux is the native CI target and macOS arm64 is the local native validation target. Windows ZIP and other platform archive mappings are covered by offline fixtures; they do not establish native execution coverage.

## [v0.1.2] - 2026-12-25

### Added

- Explicit external module cache warming (`prefetch --network`) reading frozen commits only, with optional `--match-go`, `--target`, and `--base` (`VERSION` or `latest`) to warm external and published baseline dependencies without fetching unpublished same-repository modules.
- Go minimum toolchain selection across multi-floor repositories (`modules --go-floor` and `candidate` / `verify --match-go`).
- Prospective version resolution (`--version auto`) for read-only previews and offline candidates (`plan`, `status`, `candidate`): preserves unreleased coordinated same-repository pins verbatim (keeping strict same-cohort `go.sum` verification) or derives a non-colliding `-candidate.N` version after an already-published tag; strict checks (`check --strict`) and publication previews (`tag`, `push`, `publish`) still reject `auto`.
- Symmetric `--tag` support on `verify` and `status` / `tag` / `push` / `publish`, matching `check --tag` without requiring intermediate JSON parsing.
- Automatic baseline and compatibility target selection on `api-check` (`--base latest` and `--version next-minor|next-patch`).

### Fixed

- Supplement non-conflicting external `/go.mod` checksums from sibling tracked `go.sum` files within the same frozen commit during offline consumer qualification, resolving pre-Go-1.17 transitive `/go.mod` lookups without relaxing per-module `tidy` checks, same-repository checksum checks, or external archive verification.

### Scope and limitations

- Actual Git tag creation, push, publication and remote workflow mutations (`--apply` for real releases) remain outside `v0.1.2`; projects keep their own release authority and native gates.
- Native test verification in `v0.1.2` covers Linux (CI) and macOS `arm64` (local); Windows and other release archive targets are cross-built and scheduled for native validation in subsequent releases.

## [v0.1.1] - 2026-12-25

### Changed

- Avoid duplicate Go cache restoration in `.github/workflows/release.yml` (`cache: false` on the second `setup-go` step in `validate` and on `publish`).
- Retract `v0.1.0` in `go.mod` so Go module consumers resolve `v0.1.1` cleanly without conflicting with the immutable `v0.1.0` proxy/SumDB entry.

### Scope and limitations

- Actual Git tag creation, push, publication and remote workflow mutations (`--apply` for real releases) remain outside `v0.1.1`; projects keep their own release authority and native gates.
- Native test verification in `v0.1.1` covers Linux (CI) and macOS `arm64` (local); Windows and other release archive targets are cross-built and scheduled for native validation in subsequent releases.

## [v0.1.0] - 2026-12-25 (retracted)

### Added

- Frozen Git manifest inventory (`modules`) for Go modules, `package.json` workspaces and GitHub Actions workflows, with policy loading from local files (`--policy`), committed repository blobs (`--policy-path` / `--policy-ref`), or both with byte-for-byte verification.
- Explicit multi-module release planning (`plan`) supporting `sdk`, `cli`, `app`, `test`, `example` and `benchmark` roles, independent module `versions`, `dependency` / `sdk-first` / `root-last` ordering, event-aware push batching (`tag_event_patterns`) and `sdk-first` preconditions (`required_gates`).
- Development, strict closure and published local-tag checks (`check`), including same-repository `go.sum` integrity verification, single-commit coherence (`same_commit`) and Git ancestry checks across staged release tags.
- Read-only environment diagnostics (`doctor`) reporting Git, Go toolchains, module floors, policy source/blob, SSH `allowed_signers` readability and optional `gh` discovery.
- Isolated SDK qualification (`candidate`, `verify`, `api-check`) with frozen archives, cohort checksum validation, explicit `build_only_targets` compilation/vet mode, public proxy/SumDB/direct VCS provenance corroboration and pinned `apidiff` checks.
- Offline and read-only GitHub CI evidence verification (`ci-evidence`), plus frontend npm package planning, tarball validation and dynamic plugin asset checks (`frontend`).
- Read-only release previews (`status`, `tag`, `push`, `publish`) with SSH signature checks, origin alias verification, tag/release readback and disposable signed local apply rehearsals (`rehearse --apply-local-fixture`).
- Multi-platform release archive builds (`darwin`, `linux`, `windows` on `amd64`/`arm64`) with deterministic packaging and `SHA256SUMS`.

### Scope and limitations

- Actual Git tag creation, push, publication and remote workflow mutations (`--apply` for real releases) are intentionally not implemented in `v0.1.0`; projects keep their own release authority and native gates.
- Native test verification in `v0.1.0` covers Linux (CI) and macOS `arm64` (local); Windows and other release archive targets are cross-built and scheduled for native validation in subsequent releases.
