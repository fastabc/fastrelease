# CI evidence fixture

The `sample-push` pair is a **synthetic sample** derived from the shape of a real multi-module CI run. Repository, commit, run and job identifiers are neutral placeholders (`example/sdk`, `a1b2c3d4…`, run `1000000001`); job and step names keep a realistic matrix of nine jobs and nineteen named steps. No artifacts, environment variables, logs, secrets or personal metadata are retained. A green step does **not** itself attest to individual Go or Node test events: this fixture claims none.

From the FastRelease repository:

```sh
go run ./cmd/fastrelease ci-evidence \
  --policy internal/evidence/testdata/sample-push.policy.json \
  --evidence internal/evidence/testdata/sample-push.evidence.json
```

The offline check reports `supplied-ci-observations-only` and
`independently-pinned-supplied-full-ref-attestations`. Both offline and live
verification require a pinned full-ref attestation for every run. The digest
binds the supplied observation to the policy. It cannot authenticate its source.

`ci-evidence collect --policy FILE --github` reads pinned run IDs and paginated
attempt jobs. The resulting draft has `ref_proof: policy-ref-short-name-corroborated`.
GitHub exposes the same short name for `refs/heads/master` and `refs/tags/master`.
A current ref lookup cannot reconstruct the event. Supply independent checkout
and test observations where required. Keep each job's complete ordered list of
steps, including positive, strictly increasing platform numbers, display names,
statuses and conclusions. Live readback compares every step. Each required
name must identify exactly one step. Non-required names may repeat.

For new evidence, independently obtain and review the workflow event's full ref (for example from a trusted capture of `github.ref` and exact run identity). Normalize the observation to this object, with keys in this order:

```json
{"repository":"example/sdk","run_id":1000000001,"attempt":1,"sha":"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678","ref":"refs/heads/master","workflow":".github/workflows/ci.yml","event":"push"}
```

Pin the lowercase SHA-256 of the compact UTF-8 object bytes (Go JSON encoding, no trailing newline) in the **reviewed policy** lane's `ref_attestation_sha256`. Supply the object in the corresponding run as `ref_attestation` with `ref_proof: supplied-full-ref-attestation`. Do not derive the hash from an untrusted bundle or merely copy the collector's guessed namespace. The tool verifies exact identity and digest binding, not the authenticity of independently supplied event observations. The live `--github` check corroborates repository, workflow, event, short ref name, head SHA, latest attempt and every supplied job/step. A newly started attempt invalidates an old bundle when checked live. A run may still change after observation. Never trust a bundle or policy authored by an untrusted workflow as release authorization.

Additional runs are opt-in lanes, each with its own run ID, latest attempt, workflow, event, full ref, jobs and steps; all must share the exact approved repository and SHA. For cross-repo testing, pin other repositories in `jobs[].peers` (same `{repository,sha}` shape), record each job's actual `checkouts`, list exact required test names in `jobs[].tests` in policy, and provide matching successful test events in the observed job's `tests`. Multiple jobs/runs must not share mutable artifacts to claim checkout/test evidence. No push, rerun, sign, deployment or release is implied by either success scope.
