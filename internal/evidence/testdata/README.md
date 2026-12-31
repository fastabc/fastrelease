# CI evidence fixture

The `sample-push` pair is a **synthetic sample** derived from the shape of a real multi-module CI run. Repository, commit, run and job identifiers are neutral placeholders (`example/sdk`, `a1b2c3d4…`, run `1000000001`); job and step names keep a realistic matrix of nine jobs and nineteen named steps. No artifacts, environment variables, logs, secrets or personal metadata are retained. A green step does **not** itself attest to individual Go or Node test events: this fixture claims none.

From the FastRelease repository:

```sh
go run ./cmd/fastrelease ci-evidence \
  --policy internal/evidence/testdata/sample-push.policy.json \
  --evidence internal/evidence/testdata/sample-push.evidence.json
```

The default is offline; the observations are not self-authenticating. This legacy example reports `ref_scope: legacy-supplied-full-ref-unverified` and cannot be promoted to live evidence. GitHub's run API exposes only `head_branch`: it cannot distinguish a push of `refs/heads/main` from `refs/tags/main` at the same SHA. Current branch/tag lookups cannot reconstruct historical event type.

`ci-evidence collect --policy FILE --github` reads only recorded run IDs and paginated attempt jobs. It marks `ref_proof: policy-ref-short-name-corroborated`; the full ref comes from the policy, and collection does not attest checkout SHAs or test cases. Step observations retain the platform's `number`, display name, status and conclusion in their original order. Numbered observations must match the complete ordered job step list when read back. Repeated names are allowed only for non-required steps with distinct ordered numbers; a required name must identify exactly one step. Legacy unnumbered observations can corroborate their supplied ordered subset only when the remote step display names are all unique.

For new evidence, independently obtain and review the workflow event's full ref (for example from a trusted capture of `github.ref` and exact run identity). Normalize the observation to this object, with keys in this order:

```json
{"repository":"example/sdk","run_id":1000000001,"attempt":1,"sha":"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678","ref":"refs/heads/main","workflow":".github/workflows/ci.yml","event":"push"}
```

Pin the lowercase SHA-256 of the compact UTF-8 object bytes (Go JSON encoding, no trailing newline) in the **reviewed policy** lane's `ref_attestation_sha256`. Supply the object in the corresponding run as `ref_attestation` with `ref_proof: supplied-full-ref-attestation`. Do not derive the hash from an untrusted bundle or merely copy the collector's guessed namespace. The tool verifies exact identity and digest binding, not the authenticity of independently supplied event observations. The strict live `--github` check now requires every lane to have that pinned attestation and corroborates only what the API can prove: repository, workflow, event, short ref name, head SHA, latest attempt and every supplied job/step. A newly started attempt invalidates an old bundle when checked live. A run may still change after observation. Never trust a bundle or policy authored by an untrusted workflow as release authorization.

Additional runs are opt-in lanes, each with its own run ID, latest attempt, workflow, event, full ref, jobs and steps; all must share the exact approved repository and SHA. For cross-repo testing, pin other repositories in `jobs[].peers` (same `{repository,sha}` shape), record each job's actual `checkouts`, list exact required test names in `jobs[].tests` in policy, and provide matching successful test events in the observed job's `tests`. Multiple jobs/runs must not share mutable artifacts to claim checkout/test evidence. No push, rerun, sign, deployment or release is implied by either success scope.
