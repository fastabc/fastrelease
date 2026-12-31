# FastRelease

English | [中文](README.zh.md)

**Inspect Go release manifests and their dependencies at a specific Git commit.**

FastRelease is a read-only CLI for multi-module Go and frontend repositories.
It reads local Git objects, checks SDKs and CLIs against an explicit policy
and identifies the source commit of each module in a staged or single-commit
release.

## What you get

| Command | Use it for |
| --- | --- |
| `modules` | List Go modules, package.json files and GitHub Actions workflows. Filter Go modules by role or `--go-floor`, or print one directory per line. |
| `plan` | Compute tags, dependency layers, event-aware push batches and required gates (supports `--version auto` for prospective previews). List excluded non-release modules. |
| `check` | Validate the development graph, a strict target closure (including same-repository `go.sum` integrity), or local release tags with ancestry checks. |
| `doctor` | Report Git, the build and local Go versions, module minimums, policy source/blob, SSH signers file availability and optional `gh` discovery. |
| `prefetch` | Explicitly warm the local Go module cache from frozen commits (`--network`, optional `--match-go` and `--base`) without fetching unpublished same-repository modules. |
| `candidate` | Qualify frozen SDK candidates with isolated caches, committed consumer fixtures or explicit build-only targets; optionally consume independently verified external checksum evidence. |
| `prepare-checksums` | Preview expected canonical VCS checksums and reviewed same-repository go.sum additions for an explicit, unpublished same-commit cohort. No writes or public release proof. |
| `verify` | Verify public downloads, SumDB, independent Git provenance and consumer checks (supports `--tag` and `--match-go`). |
| `api-check` | Compare frozen SDK APIs concurrently with offline same-repository resolution, rejecting breaking changes and patch additions (supports `--base latest`, `--version next-minor\|next-patch`, `--jobs`, and `--skip-pin-only`). |
| `qualify` | Compose frozen source, prefetch, authenticated evidence and one candidate/source/published consumer trial. |
| `tidy check` | Check frozen source dependency hygiene without executing consumer tests. |
| `artifacts` | Plan and verify exact native archive sets, checksums, optional SBOM/build info. |
| `docs check` / `notes extract` | Check frozen Markdown links, version references and release notes. |
| `check imports/closure` / `assert-tests` | Check package dependency boundaries and required Go test JSON evidence. |
| `ci-evidence` | Check exact SHA, workflow attempts, jobs and steps. |
| `frontend` | Plan npm packages and verify tarballs and dynamic bundles. |
| `status` / `tag` / `push` / `publish` | Inspect or preview release actions (`--tag` supported; `status` also supports `--version auto`); never write. |
| `rehearse` | Exercise real signed local Git tags, exact pushes, and recovery in self-generated temporary repositories. |

Manifest compliance is not proof of consumer, CI, artifact or platform success.
Qualification requires explicit source trust; public network verification is
opt-in. FastRelease does not create tags, push, or publish; `--apply` is not
implemented for real releases. The isolated `rehearse --apply-local-fixture`
command accepts no external repo or remote and creates only disposable fixtures.
Keep each project's native release gates in place.

### v0.2.1 qualification entry points

Use `modules --format github-matrix` to freeze CI inputs. Pass either
`{include: .include}` (one job per module, key `module`) or
`{include: .sdk_groups}` (one job per Go floor, keys `go` and `targets`)
to the runner. A published `--role sdk` matrix checks the SDKs and their
dependencies without requiring an unrelated CLI tag.

`qualify --network --trust-fixtures` binds prefetch and consumer verification
to the same temporary evidence. For a source rehearsal use `--source-mode
--version auto`. Formal candidates require an explicit version outside the
reserved `-candidate.N` range. Use `--staged` with real upstream tags and
authenticated sums. For `--published` supply the exact version and omit
`--ref`. Choose one selector from `--match-go`, `--target` (including `all`)
and, for `verify`, `--tag`.
Formal public GitHub candidates check exact tag absence before and after
qualification. Non-GitHub source can prove only local tag absence, not remote absence.

```sh
fastrelease modules --repo . --ref "$SHA" --policy-path tools/release-policy.json \
  --format github-matrix --role sdk > matrix.json
jq -c '{include: .include}' matrix.json
jq -c '{include: .sdk_groups}' matrix.json
fastrelease qualify --repo . --ref "$SHA" --policy-path tools/release-policy.json \
  --version "$VERSION" --match-go --go "$GO" --network --trust-fixtures
```

Additional read-only entry points: `ci-evidence collect`, `artifacts plan/verify`,
`docs check`, `notes extract`, `check imports/closure`, `assert-tests`, and
`tidy check`. These check frozen source, exact CI and artifact metadata, and
actual dependency/test evidence; project-native build/smoke/service tests,
runner setup and publication authority are still the consumer's responsibility.
Private origin verification is explicit (`verify --channel private-origin`);
it must not be reported as public proxy/SumDB and direct provenance.
SDK Release titles default to the bare version; standalone CLI titles retain
`(CLI)`. CI metadata collection establishes only facts the GitHub API exposes:
a short head name cannot distinguish an identically named branch and tag.
Both offline and live checks require a policy-pinned full-ref attestation
for each run and strictly increasing positive step numbers. Collection produces
a draft. Live verification compares the complete ordered step list for every job.
See the [CI evidence format](internal/evidence/testdata/README.md).
`publish --remote-readback --release-assets FILE --release-latest true|false`
compares an independently reviewed asset set with GitHub-reported digests
and Latest state; it does not verify downloaded bytes or authorize publication.


Optional top-level policy objects are `docs`, `artifacts`, and `quality`.
The respective command validates its own schema; absence of a quality profile
does not invent dependency boundaries. Archive structure is not native smoke
evidence. Public external downloads use direct/official-proxy fallback, while
published SDKs still require both independent origins. Private-source
verification accepts a single explicitly reviewed immutable source commit
and does not expose credentials to consumer fixtures.

```sh
fastrelease docs check --repo . --ref "$SHA" --policy-path tools/release-policy.json --version "$VERSION"
fastrelease notes extract --repo . --ref "$SHA" --version "$VERSION" --component all --github "$REPO_URL"
fastrelease artifacts verify --repo . --ref "$SHA" --policy-path tools/release-policy.json --version "$VERSION" --dist-dir ./dist
fastrelease check closure --repo . --ref "$SHA" --policy-path tools/release-policy.json \
  --profile root --trust-source --go "$GO" --mod-cache "$(go env GOMODCACHE)"
fastrelease assert-tests --repo . --policy-path tools/release-policy.json --profile unit --input ./test.json
```

An optional reviewed API report (`--reviewed-report FILE
--reviewed-report-sha256 HEX`) binds both policies, full dependency closures,
the actual Go toolchain and every comparison result. It can authorize only
exact reviewed compatibility changes, not skipped or failed execution.

Frontend `tarball` / `dynamic` support `--integrity` with an independently
reviewed SHA-256 (npm tarballs also support sha512 SRI); without an expected
digest they only prove structure and report a computed digest.


## Getting started

### Installation

These examples target v0.2.1. Before its tag and archives are published, build the candidate from this checkout; never substitute unpublished Action IDs or archive digests.

Download a prebuilt archive and verify `SHA256SUMS` from GitHub Releases
(`darwin`, `linux`, and `windows` for `amd64` and `arm64`), or install from
source with Go 1.25.0 or later:

```sh
GOWORK=off GOTOOLCHAIN=local go install github.com/fastabc/fastrelease/cmd/fastrelease@v0.2.1
```

**Pinned CI install (no Go or sudo).** Use `get.sh` or the root composite
action with the exact release tag and the independently reviewed platform
archive SHA-256 from `SHA256SUMS`. Use a private directory you control,
including its parents, not a shared writable directory:

```sh
set -e
FASTRELEASE=$(sh ./get.sh --version v0.2.1 \
  --sha256 <LINUX_AMD64_ARCHIVE_SHA256> \
  --bin-dir "$HOME/.local/bin")
"$FASTRELEASE" version
```

Keep the reviewed **archive digest for the runner's OS/CPU** in the consumer repo.
The installer checks both the published manifest and archive bytes before running
a version check and atomically replacing the executable. Its only success output
is the absolute path. Linux/macOS need `sh`, `curl`, `tar`, and `sha256sum` or
`shasum`; Windows uses Git Bash (or another supported POSIX shell) and the native ZIP-capable `System32/tar.exe`, falling back to Info-ZIP `unzip` if the system tar is unavailable.

For GitHub Actions, pin the action reference to the **full reviewed commit SHA**
of the release tag and supply the independently reviewed digest of the runner's
archive. This sets `FASTRELEASE` for later steps and exposes a `path` output;
it does not change PATH or grant permissions.

```yaml
- uses: fastabc/fastrelease@<FULL_COMMIT_SHA> # v0.2.1
  with:
    version: v0.2.1
    sha256: <LINUX_AMD64_ARCHIVE_SHA256> # Linux amd64
- run: '"$FASTRELEASE" version'
```

Pin installer source and target archive separately. Do not fetch and execute a
moving branch or derive the trusted digest from the same download. `go install`
is a source-build alternative, not a test of the shipped archive. Keep each
consumer's release gates unchanged.

**Platform support:** The release workflow runs native tests on Linux; local
native validation is on macOS `arm64`. The installer fixture suite covers all
six OS/CPU archive mappings. Windows and other release archive targets are
cross-built, not natively validated by these fixtures.

### Build from source

Build from the repository root with Git and Go 1.25.0 or later. The only Go
dependency is `golang.org/x/mod`. All commands default to the current repository
and its committed `HEAD`. Uncommitted files never supply source data.

This repository ships no project policy. Keep each reviewed policy outside the
public tree (for example under `examples/projects/`, ignored by Git) and pass
it with `--policy`, or read a committed policy directly from the target
repository with `--policy-path`. Go module commands that accept `--policy-ref`
can pin the policy to a separate commit. When both policy inputs are supplied,
their bytes must match.

```sh
export GOWORK=off GOTOOLCHAIN=local
REPO=../example-sdk
POLICY=examples/projects/go/example-sdk.json   # local, not committed

go build -mod=readonly -o ./fastrelease ./cmd/fastrelease
./fastrelease modules --repo "$REPO" --ref HEAD
./fastrelease modules --repo "$REPO" --policy "$POLICY" \
  --version v1.0.0 --role sdk --format dirs
./fastrelease doctor --repo "$REPO" --policy "$POLICY"
./fastrelease doctor --repo "$REPO" --policy-path tools/release-policy.json
```

JSON is the default output. `requires` contains exact same-repository edges.
`external_requires` holds the remaining pins. `unresolved` flags references
under the root namespace with no matching manifest. A package's `private`
flag and local dependency links describe the workspace only.

### Replay a staged release

```sh
./fastrelease plan --repo "$REPO" --policy "$POLICY" \
  --ref refs/tags/v1.0.0 --version v1.0.0
./fastrelease check --repo "$REPO" --policy "$POLICY"
./fastrelease check --repo "$REPO" --policy "$POLICY" \
  --ref refs/tags/v1.0.0 --strict --version v1.0.0 \
  --target . --target wire
./fastrelease check --repo "$REPO" --policy "$POLICY" \
  --ref refs/tags/client/v1.0.0 --tag client/v1.0.0
./fastrelease check --repo "$REPO" --policy "$POLICY" \
  --published --version v1.0.0
```

In a staged release, an upstream base layer (such as `.` and `wire`) can pass
strict checks at an earlier commit while downstream modules still carry local
replacements; downstream modules are pinned and tagged at a descendant commit.

- `check` validates the entire graph, including tests. A local replacement must point to the exact SDK directory (unless explicitly declared in `development_external_replaces`). An internal `v0.0.0` requires that replacement. Toolchain and exclude overrides are rejected on publishable modules.
- `--strict --version` additionally checks each selected target and all its upstream dependencies. It rejects replacements, placeholder and rehearsal versions, internal pins that differ from the requested version, and missing or mismatched same-repository `go.sum` entries (exact upstream `/go.mod` hash plus valid `h1:` archive hash for direct requirements). The default selection is all publishable targets.
- `--tag` derives a strict target and version from a tag name. `--ref` independently selects the commit to inspect. Use the exact `refs/tags/...` ref to inspect the tagged tree.
- `--published --version` gets the inventory from the local root tag and checks each selected module and dependency at its own tag. It excludes `--ref` and `--tag`, enforces single-commit coherence when `same_commit` is true, and verifies Git ancestry between upstream and downstream tags in staged releases. The report records the commit, `go.mod` SHA-256 and configured fixture blob ID. Public availability and consumer tests remain separate.
- `doctor --allowed-signers FILE` checks readability for this run only. Otherwise Git supplies the configured path. Readability does not establish trust.

## Project policy

Pass a reviewed JSON file with `--policy`, a committed repository path with
`--policy-path`, or both. Reports include `policy_sha256` (and `policy_blob`
when loaded from Git). The minimum policy names the root module and classifies
every module directory.

```json
{
  "module": "example.org/lib",
  "roles": {
    ".": "sdk",
    "wire": "sdk",
    "client": "sdk",
    "cmd/tool": "cli",
    "internal/integration": "test"
  },
  "same_commit": true,
  "release_order": "sdk-first",
  "tag_event_patterns": ["cmd/tool/v*"],
  "partial_fixtures": true,
  "fixtures": {
    ".": "tools/testdata/root_test.go"
  },
  "build_only_targets": ["wire", "client"]
}
```

- `roles` classifies every discovered Go module as `sdk`, `cli`, `app`, `test`, `example` or `benchmark`. Only `sdk` and `cli` receive Go module tags; `app` modules are inventory-only.
- `fixtures` maps SDK directories to committed consumer test files. When `partial_fixtures` is true, SDKs without fixtures may be listed explicitly in `build_only_targets` to run blank-import compilation and `go vet` against the module archive; build-only targets report `tests_passed: 0` and a distinct scope (`build-only-no-fixture`) so they cannot be mistaken for fixture tests.
- `root_requires` fixes the exact root `go.mod` require set (including indirect requirements) and aligns matching pins across modules. `exact_dependencies` and `forbid_dependencies` constrain transitive same-repository dependencies by directory. `forbid_requires` blocks named modules in a specific `go.mod`, including indirect requirements.
- `versions` permits independent module versions, `release_order` selects `dependency`, `sdk-first` or `root-last` ordering, and `same_commit` requires one source commit for all targets.
- `tag_event_patterns` declares which tags trigger GitHub Actions workflows (supporting `*` and `**`). Event-triggering tags are capped at 3 per push; non-triggering tags stay in one atomic push per phase. Omitting `tag_event_patterns` conservatively caps every push at 3 tags.
- Unknown fields and duplicate keys fail.

Use canonical releases such as `v1.2.3` or `v1.2.3-rc.1`. A module path may
end in `/v2` when `go.mod` stays at the module root. Physical major-version
subdirectories remain unsupported.

## Independent consumers and other products

```sh
./fastrelease prefetch --repo "$REPO" --policy-path tools/release-policy.json \
  --match-go --network
./fastrelease candidate --repo "$REPO" --policy-path tools/release-policy.json \
  --version auto --match-go --trust-fixtures
./fastrelease verify --repo "$REPO" --policy-path tools/release-policy.json \
  --tag client/v1.0.0 --published --network --trust-fixtures
./fastrelease api-check --repo "$REPO" --policy-path tools/release-policy.json \
  --base latest --version next-minor --trust-source --tool-network
./fastrelease api-check --repo "$REPO" --policy-path tools/release-policy.json \
  --base latest --version next-minor --skip-pin-only --trust-source --tool-network
./fastrelease frontend plan --repo "$WEB_REPO" --policy "$FRONTEND_POLICY"
./fastrelease status --repo "$REPO" --policy-path tools/release-policy.json --version auto
./fastrelease rehearse --apply-local-fixture
```

Candidates use frozen Git objects and synthetic module archives, never as
published evidence; release-ready pins also verify committed cohort `go.sum`
hashes against the actual computed archive and `go.mod` hashes. For read-only
previews and offline candidates (`plan`, `status`, `candidate`), `--version auto`
selects an unreleased coordinated same-repository pin verbatim (preserving
strict `go.sum` checks) or derives a non-colliding `-candidate.N` version after
an already-published tag; strict checks (`check --strict`) and publication
previews (`tag`, `push`, `publish`) still require an explicit version or `--tag`.
`--match-go` selects only SDK modules whose declared Go floor matches `--go`.
`prefetch --network` warms the local module download cache from frozen commits
(excluding unpublished same-repository modules; add `--base latest` to also warm
published baseline modules for offline `api-check`). Public verification
compares proxy downloads with independent Git provenance and accepts `--tag`
symmetrically with `check`. `--trust-fixtures` trusts the selected source;
isolated Go caches are not a process sandbox. The pinned `apidiff` utility needs
Go 1.26 or later; `--tool-network` enables fetching that utility only (or pass
`--apidiff` for a preinstalled pinned binary). Source dependencies must be
available locally; same-repository dependencies are resolved offline from the
materialized frozen trees without network access. `api-check` runs modules
concurrently (`--jobs N`), reports each target's `status` (`checked`,
`unchanged`, `skipped_pin_only`, `new`), losslessly skips unchanged modules,
and loads newly added SDK modules without failing on historical baseline
`go.sum` omissions. Add `--skip-pin-only` for faster local iteration when
satellites only bumped same-repository pins and all upstream dependencies are
checked in the same run (reported under scope
`frozen-public-go-api-native+skip-pin-only`). Use `--base-policy` for a
separately reviewed historical policy when fixture paths or independent module
versions differ.

### Candidate evidence and same-commit checksum preparation

A frozen SDK may have a complete production `go.sum` yet an independent
consumer can select additional public module versions or graph-only
`/go.mod` entries because of MVS. Do not insert those into the producer's
production ledger merely to pass a scratch consumer test. Obtain a scoped
checksum evidence file with a trusted online step, then use it in an offline
candidate with the same version, commit, policy, targets and Go toolchain:

```sh
# The directory must be private and the evidence file must not already exist.
EVIDENCE_DIR=$(mktemp -d)
./fastrelease prefetch --repo "$REPO" --policy-path tools/release-policy.json \
  --version v0.2.1-candidate.0 --network --match-go \
  --evidence-out "$EVIDENCE_DIR/graph.json" > "$EVIDENCE_DIR/report.json"
# Copy evidence_sha256 from the trusted prefetch report, not from an untrusted
# evidence file. Use the same explicit Go binary/target flags in both steps.
./fastrelease candidate --repo "$REPO" --policy-path tools/release-policy.json \
  --version v0.2.1-candidate.0 --match-go --trust-fixtures \
  --evidence "$EVIDENCE_DIR/graph.json" --evidence-sha256 "$REVIEWED_EVIDENCE_SHA256"
```

The evidence is supplemental and scoped to the frozen qualification inputs.
The trusted acquisition step obtains additional public module identities with
SumDB authentication. It prefers direct VCS and falls back to the official Go
proxy for availability failures. Opportunity-first direct attempts have an
18-second budget; within one prefetch, a known GitHub repository whose direct
route fails for availability and whose proxy proof succeeds can prefer the
proxy for other submodules (direct retry remains available). Transient failures receive bounded per-module
retries without restarting the entire qualification. Warming the consumer cache
uses the independently verified file proxy instead of downloading the same ZIP
again. Checksum or trust errors
are terminal. Both independent routes remain mandatory for the released SDK
itself; no CI configuration or global GOPROXY change is required. A digest
protects the handoff only if obtained from that trusted step independently
of the file; it is not a signature or an attestation by itself. Keep the file and trusted digest in one private CI job
or authenticate the artifact between jobs. The evidence does not override
tracked checksums, authorize a private dependency, provide any same-repository
checksum, waive tidy integrity, or qualify a public release. The original
candidate without evidence remains strict. For an exact same-commit published
cohort, acquire evidence against its frozen root tag (`prefetch --ref
refs/tags/v0.2.1 --version v0.2.1 ...`), then optionally pass the same evidence
and trusted digest to `verify --published --network`. The normal public tag,
proxy/SumDB and independent direct-origin verification are still mandatory;
evidence bound to a different commit/closure, including staged tag cohorts
that do not match the frozen source, is rejected.

For a policy with `same_commit: true`, if all modules already pin an explicit
coordinated, not-yet-tagged version, use:

```sh
./fastrelease prepare-checksums --repo "$REPO" \
  --policy-path tools/release-policy.json --version v0.2.1
```

The read-only report uses expected canonical VCS module archives in dependency
order, including proposed upstream go.sum changes when necessary. Review
`go_sum_additions` and the proposed file contents and hashes, apply only the
approved additions in the source project, then commit and repeat against the
new frozen commit. `ready: true` means no further additions are needed; it does
not attest tests, a public tag, SumDB or publication. Run the ordinary strict
check and exact-version candidate on that final commit. Only normal public
verification after actual publication can establish public checksum provenance.
If the source or policy changes, recompute the report. Existing local release tags cause a refusal, and conflicting recorded
checksums are not silently overwritten. This offline command cannot establish
absence of a remote tag; verify the release-channel state separately.


CI evidence can be checked offline (see
[sample evidence](internal/evidence/testdata/README.md)); `--github` explicitly
enables read-only remote corroboration. Frontend tarball and dynamic validation
require actual artifacts and a local reviewed package policy. Local builds
never attest npm publication.

## Development

```sh
export GOWORK=off GOTOOLCHAIN=local
go mod tidy -diff
go mod verify
test -z "$(gofmt -l cmd internal scripts)"
go vet -mod=readonly ./...
go vet -mod=readonly ./scripts/release_dist.go
go test -race -mod=readonly -count=1 ./...
go build -mod=readonly -o ./fastrelease ./cmd/fastrelease
python3 -B -m unittest discover -s scripts -p 'test_*.py'
```

Public tests use temporary Git repositories and synthetic `example.org`
policies. Local policies under `examples/projects/` and real-repository replays
in `*_local_test.go` are ignored by Git and skip when absent; set
`FASTRELEASE_REQUIRE_LOCAL_POLICIES=1` and `FASTRELEASE_REQUIRE_REPLAY=1`
during local acceptance to turn missing policies or checkouts into failures.

The [CI workflow](.github/workflows/ci.yml) tests the minimum and the current
project toolchains. The [release workflow](.github/workflows/release.yml) runs
tests and verifies six archives plus `SHA256SUMS`. Use an empty directory
for `release_dist.go build --out`. A root version tag triggers an independent
rebuild and publication with notes from the tagged CHANGELOG. Manual runs
only validate. Retries check metadata and download existing assets for byte
comparison. Only a matching draft may receive missing assets. A final readback
checks the published set. Local replays are absent from public checkouts.

## License

[MIT](LICENSE)
