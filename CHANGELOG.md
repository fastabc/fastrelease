# Changelog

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
