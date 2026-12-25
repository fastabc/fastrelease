# CI evidence fixture

The `sample-push` pair is a **synthetic sample** derived from the shape of a real multi-module CI run. Repository, commit, run and job identifiers are neutral placeholders (`example/sdk`, `a1b2c3d4…`, run `1000000001`); job and step names keep a realistic matrix of nine jobs and nineteen named steps. No artifacts, environment variables, logs, secrets or personal metadata are retained. A green step does **not** itself attest to individual Go or Node test events: this fixture claims none.

From the FastRelease repository:

```sh
go run ./cmd/fastrelease ci-evidence \
  --policy internal/evidence/testdata/sample-push.policy.json \
  --evidence internal/evidence/testdata/sample-push.evidence.json
```

The default is offline; the observations are not self-authenticating. Add `--github` to require the GitHub CLI's current read-only API results for the selected repository, workflow, event, short ref name, head SHA, latest attempt and every supplied job/step. This reads only the recorded run IDs and their paginated attempt jobs; it cannot attest to the full ref namespace (the API has `head_branch`), requested SHA, checkout SHAs or executed test cases. Obtain those facts from trusted event payloads and per-job checkout/test evidence. A newly started attempt invalidates an old bundle when checked live. A run may still change after observation. Never trust a bundle or policy authored by an untrusted workflow as release authorization.

Additional runs are opt-in lanes, each with its own run ID, latest attempt, workflow, event, full ref, jobs and steps; all must share the exact approved repository and SHA. For cross-repo testing, pin other repositories in `jobs[].peers` (same `{repository,sha}` shape), record each job's actual `checkouts`, list exact required test names in `jobs[].tests` in policy, and provide matching successful test events in the observed job's `tests`. Multiple jobs/runs must not share mutable artifacts to claim checkout/test evidence. No push, rerun, sign, deployment or release is implied by either success scope.
