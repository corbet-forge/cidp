# cidp

**Source:** cut from infra `scripts/forge-state.py` at `b5e4c2782e` (the declaration format at that cut), plus these later
changes of the source, each with its own tests carried over: `moved_from` (`f399cdc425`), its case fix, the placement path of a
copy rule matched in any letter case (`dc2a74e2bc`), `derived_protection` (`c33ecd0b02`), `signed_push` (`d3bc3d8f09`), the
`archived` setting (`e61d63021c`), `ci-dispatch` (and `archived` deriving Actions off), and `priority_orgs`.

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

cidp keeps a Forgejo in the state a file declares: organizations, repositories (settings, topics, hooks, deploy keys,
branch protections), teams, organization Actions secrets, system hooks and OAuth2 applications. It is a port, slice by
slice, of `scripts/forge-state.py` of the infra repository; the declaration (`configs/forge/forge-state.json`) does not
change format.

The workspace also holds `cfrgp`, cfrg's placement: the declared model of where each repository lives, its pure
decisions and making the copies match it. Beside it sits `cfrgnative`, the `cfrg native` command group and
`cfrg rename`. Both moved here from the cfrg repository with their history.

The member `contexts` (`cidp-contexts`) is the one reader of "which status contexts must a pull request have": `plan`,
`apply` and `contexts` use it, and so does `cidt-renovate` (classify, `protect-verify`, `merge-green`). It reads a workflow
file as Forgejo does (YAML; `<workflow name> / <job> (pull_request)`, the job's `name:`, else its key). A job is required only
when a pull request always produces its status and it can be named before the run: not one of a file `ccid render` did not
write, of a workflow without a name or with a `paths` or `paths-ignore` filter on `pull_request`, and not a matrix job. It does
not read `types` or `branches` filters of the trigger, two jobs of one name or a `${{ }}` expression in a job name (the key
stands for it): a rendered workflow has none of them.

Status: pilot (`0.3.0`). Every mode of the script is here and tested against `cidf::testing::FakeForgejo` (the script's own
tests carried over) and, read-only, against the live forge.

| Mode | State |
|---|---|
| `validate` | every rule of the declaration (types, patterns, references, the placement's agreement); `archived` is a setting (a boolean) and is applied last |
| `forbidden-list` | the forge guard's list, byte-equal to the script's |
| `moved-list` | the guard's list of moved repositories (`moved_from`): one `destination source commit` line each, byte-equal to the script's |
| `signed-push-list` | the guard's list of the repositories whose pushes must be signed (`signed_push`): one `owner/repo scheme mode refs keys-list keys-dir` line each, byte-equal to the script's |
| `plan` | the system hooks and OAuth2 applications, then the organizations (identity, description, teams, organization Actions secrets) and the repositories: absent, create (plan only), renamed, visibility drift, forbidden or private history, CI derived from `.ci/ccid.toml`, `ci-workflow-missing`, `ci-missing`, settings, topics, hooks, deploy keys, declared branch protections, and the derived correction of an existing branch protection's required status checks (`branch-protection-derived-update`; none is ever created; a rendered workflow that is no valid YAML is read line by line). With `--digests`, only selected repositories are read per-repository. `--only OWNER/REPO...` restricts the run to those repositories (a fresh CI read, the probe cache and the digests untouched, organizations, system hooks, OAuth2 applications, teams and organization secrets skipped, an absent one reported `absent`). `archived` is a setting and is applied last (`archived: false` lifts the archive first; a repository declared archived that is archived on the forge keeps the rest of its state as it is; one declared archived is also left out of the derived protection correction in the run that archives it, which the script is not: the forge answers 423 there) |
| `apply` | the same objects, written: each write is read back and a write the forge does not show is an error. Hook, system hook and organization secret values come from `--secret-dir` (the unit's decrypted files) or the brain's sops files; a value is sent when its object is created or differs, and again only with `--rotate-hook-secrets`. It is the one mode that holds an `Editor`; a plan holds none and its transport is read-only. With `--state-dir DIR` the run is a unit: its verdict (`status.json`: `healthy`, `drift` with at most twenty lines, or `failing` with the error) is published there and the exit status is 0 in every case (`--only` is refused together with `--state-dir`: a run of named repositories is no verdict of the forge) |
| `check` | the ccid gate: the declaration, the ccid policy (`--settings`) and the live visibility agree on every location (Forgejo through the API; GitLab and Bitbucket anonymously and, with `--ssh-dir`, by `git ls-remote` over the repository key where a private repository cannot be read that way, otherwise through their API with a token, for Bitbucket one file per repository); one `visibility-parity` JSON line |
| `shadow` | the shadow comparison, before cidp replaces the script in the watcher pod: the script's `plan` (S1, E1), then this program's `plan --full` as a child (C, EC), then the script's `plan` again (S2, E2); `same` is true when the script reads agree and C/EC match them byte for byte, `unstable` when the forge moved between the script reads, `error` when a child cannot start or outlives `--limit-seconds`. One sample is appended to `--record FILE` (the last 50, written atomically) and printed as one JSON line; the exit status is 0 whatever the samples say (2 on a usage error) and no child stderr is ever printed or stored. With `--digests FILE` the cidp child is then run twice with `--digests FILE` instead of `--full` and the second output is compared with C (`walk_same`). `--status FILE` prints the exit rule (B5): `clean` when the last 10 stable samples are all `same`, at least one of them `after_changes`, and the walk was exercised with no `walk_same: false` among them. The cidp side is this executable as a child; the test-only environment variable `CIDP_SHADOW_CIDP`, when set, replaces it (the tests use a fake program; production never sets it). A command line containing the word `apply` (the script's or `--cidp-arg`) is refused with exit 2: a shadow never writes. The digests walk runs between the two script reads, so a forge change during it makes the sample `unstable`, never a false `walk_same: false` |
| `runners` | the rows of ephemeral runners that are offline, of every organization and of the token's user, which the forge keeps for good when such a runner never took a job. A row is due when every sweep has seen it offline for `--offline-hours` (default 24). Without `--remove` the due rows are printed (`would-remove`) and nothing is written to the forge. With it `--name PATTERN` (repeatable, `*` for any run of characters) says whose rows may go (others are printed as `kept`) and `--offline-hours` may not be below 3, the longest a job may run; the sweep then waits 20 minutes, longer than the forge lets a job's runner be silent, reads each row again and removes it if it is still offline, at most five a second. `--state-dir` (required) keeps the first sighting of each offline row, for one forge: with another forge's address the clock starts again. A removal against `--forge-url` is guarded as an apply is |
| `contexts` | the required pull-request status contexts of the given workflow files (`FILE...`), one per line on stdout in the order and spelling `plan` uses for branch protection; what is left out (a file not rendered by ccid, a workflow without a name, a path-filtered trigger, a matrix job) on stderr. No declaration is read. Fail closed: no `FILE`, an unreadable or non-UTF-8 file, or a rendered file that is no valid YAML, exits non-zero with nothing on stdout |

```text
cidp validate                      # in a checkout holding configs/forge/forge-state.json and placement.json
cidp forbidden-list
cidp moved-list
cidp signed-push-list
cidp plan --secrets DIR [--state-dir DIR] [--digests FILE] [--full] [--only OWNER/REPO... [--skip-unknown]]
cidp apply --secrets DIR [--secret-dir DIR] [--state-dir DIR] [--digests FILE] [--full] [--only OWNER/REPO... [--skip-unknown]] [--rotate-hook-secrets]
cidp check --settings FILE --token-dir DIR --ssh-dir DIR
cidp shadow --record /state/shadow.json --revision <rev> --digests /state/shadow-digests.json --cidp-arg=--token-dir --cidp-arg=/tokens ... -- python3 -I scripts/forge-state.py plan --token-dir /tokens ...
cidp shadow --status /state/shadow.json
cidp contexts .forgejo/workflows/ci.yml .forgejo/workflows/tests.yml
cidp runners --state-dir DIR [--offline-hours N] [--name PATTERN]... [--remove]
```

The declaration names them: `personal_namespaces` (users of the forge that own repositories) and `reserved_identities`
(names that are only a single-sign-on login). Both are required and not empty. A reserved name is refused as organization,
personal namespace and repository owner; an organization may not take a personal account's name. Nothing is built in.

`plan` and `apply` read the rendered workflows of the repositories whose protection they derive (one listing and one read per
file, cached in `--state-dir` like the CI probe): `--protection-budget N` (default 400) and `--ci-probe-budget N` (default 160)
limit the requests of one run; what a run does not reach is left to the next.

An `apply` takes the repositories that changed since they were last probed (`updated_at` is not the one of a cached
probe, or there is none) first, each with its reads and corrections, so that a budget or the time limit of a run cuts only
what did not change. Among those that did not change, the oldest probe comes first, so budgets that cut every run still
reach each repository in turn. A `plan` spends its probe budget in the same order (never probed or pushed since first, then
the oldest probe). What a run did not reach is named: on standard error, and in the verdict's `status.json` under
`unreached`. The repositories the CI probe budget left out are counted as `ci_unprobed`, in the summary line and in
`status.json`: their Actions switches were not judged, whatever the rest says.

The work of one repository that fails is reported (`{"repository", "failed"}`, and `failed` in `status.json`) and does not
stop the others; the run fails at its end.

`--only OWNER/REPO...` restricts `plan` and `apply` to the named repositories; with another mode, or with `--state-dir`, it is a usage error (exit 2). The summary line lists them under `only`, each once, in the declaration's or the placement's spelling. A name neither the declaration nor the
placement knows is named on standard error and left out, and the run exits 2; with no known name the call is refused
(exit 2) before the forge is asked anything. With `--skip-unknown`, for a caller that names whatever a push came from,
such a name is still named on standard error but does not fail the call: the exit is that of the known names, and with
no known name the run ends 0 without asking the forge. A repository passed over this way is still seen by a run without
`--only`, which lists every repository of the forge: an undeclared public one is visibility drift, one with code and no
`.ci/ccid.toml` is `ci-missing`, and an undeclared private one is the declared default, which no run reports as missing.

With `--digests FILE`, a successful run records every clean repository's digest (written atomically, only on
success), and the next run reads only the repositories it selects -- new, changed (its listing view, its declaration
entry, the global declaration or placement, or this program's source moved), or expired after the probe TTL --
while the listing and the visibility comparison still run for every repository. `--full` ignores the stored
digests and observes everything again (new ones are still written). The per-repository reads of the selected
repositories run concurrently behind one adaptive gate (an AIMD limit on requests in flight, no fixed pace);
writes stay serial and a write is never retried by the transport.

Exit status: 0 done, 1 the run failed, 2 usage error, 3 drift (`plan` and `apply`).

`apply` writes to the live forge. `plan` sends GET requests only, never follows a redirect, and takes the token as one value: from
`api_token` of `<secrets>/forgejo.yml` through sops, or from the file `<token-dir>/forgejo`. Nothing secret is printed.
Visibility is compared and reported, never written: the typed bodies of the write side have no such field, and under them
the apply transport refuses any write other than a repository's creation whose JSON body carries `private`, `visibility`,
`internal` or `is_private`.

## Placement tools

The member `placement` (binary `cidp-placement`) keeps the placement file (`configs/forge/placement.json`) true to what
happened on the outside forges. It is a port of `tools/placement-apply-transfers.py` and `tools/placement-record-ids.py`
of the infra repository; the file is written byte for byte as those wrote it.

| Command | What |
|---|---|
| `cidp-placement apply-transfers --placement FILE [--check] REPORT\|-` | records the finished moves of a bridge report (an object with `repositories` or `rows`, a list of rows, or a log with one JSON object per line) in the destination that matches; exit 2 when no or several destinations match; `--check` writes nothing and exits 1 when the file is stale |
| `cidp-placement record-ids --placement FILE [--forget-missing] [--check] [--gitlab-base URL] [--bitbucket-base URL]` | records the live GitLab project and group ids and the Bitbucket uuids and project keys of the declared destinations (tokens `CFRG_GITLAB_TOKEN`, `CFRG_BITBUCKET_TOKEN`); `--forget-missing` nulls the id of a Bitbucket repository that is gone |

`--placement` has no default: the caller names the file. `pyjson` (Python's JSON text) is taken from the library letter
`cidl` on its `main` branch, the same source as `cfrgl`.

The `cidp` release (tag `cidp-v<version>`) publishes both `cidp` and `cidp-placement` as static Linux x86_64 binaries
(`cidp-v<version>-x86_64-unknown-linux-musl` and `cidp-placement-v<version>-x86_64-unknown-linux-musl`).

## Build

The sibling letters (`cidc`, `cidf`, `cidg`, `cidl`, `cidu`) are git dependencies on each repository's `main`
branch (`branch = "main"` in the manifests); `Cargo.lock` holds the commit a build with `--locked` takes. To build against a
local checkout of one, add a `[patch."https://git.corbet.ch/corbet-forge/cidf"]` table (or the sibling's address) in a config
file that is not committed.

```text
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

## Licence

LGPL-3.0-only WITH LGPL-3.0-linking-exception (see `LICENSE` and `LICENSES/`).
