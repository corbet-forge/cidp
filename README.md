# cidp

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

cidp keeps a Forgejo in the state a file declares: organizations, repositories (settings, topics, hooks, deploy keys,
branch protections), teams, organization Actions secrets, system hooks and OAuth2 applications. It is a port, slice by
slice, of `scripts/forge-state.py` of the infra repository; the declaration (`configs/forge/forge-state.json`) does not
change format.

Status: pilot (`0.1.0`). What is in the table works and is tested against `cidf::testing::FakeForgejo` and, read-only,
against the live forge. What is not in the table does not exist yet: those modes answer "not yet ported" and exit 2.

| Mode | State |
|---|---|
| `validate` | every rule of the declaration (types, patterns, references, the placement's agreement) |
| `forbidden-list` | the forge guard's list, byte-equal to the script's |
| `plan` | organizations and repositories: identity, description, absent, create (plan only), renamed, visibility drift, forbidden or private history, CI derived from `.ci/ccid.toml`, `ci-workflow-missing`, `ci-missing`, settings, topics. Not yet: hooks, deploy keys, branch protections, teams, organization secrets, system hooks, OAuth2 applications |
| `apply` | organizations and repositories: the organization description, create, settings, topics; each write is read back and a write the forge does not show is an error. It is the one mode that holds an `Editor`; a plan holds none and its transport is read-only. Not yet: the same for hooks, keys, protections, teams, secrets, system hooks and applications |
| `check`, `--only`, the verdict of `apply --state-dir`, `--rotate-hook-secrets` | not yet |

```text
cidp validate                      # in an infra checkout: configs/forge/forge-state.json and placement.json
cidp forbidden-list
cidp plan --secrets ~/agents/knowledge/secrets [--state-dir DIR]
cidp apply --secrets ~/agents/knowledge/secrets
```

Exit status: 0 done, 1 the run failed, 2 usage error or a mode not yet ported, 3 drift (`plan`).

`apply` writes to the live forge. `plan` sends GET requests only, one every 0.5 s, never follows a redirect, and takes the token as one value: from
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
`cidl` as a git dependency on a published revision.

## Build

`cidf` is a git dependency on a published revision (`Cargo.toml`); to build against a local cidf checkout, add a
`[patch."https://git.corbet.ch/corbet-forge/cidf"]` table in a config file that is not committed.

```text
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

## Licence

LGPL-3.0-only WITH LGPL-3.0-linking-exception (see `LICENSE` and `LICENSES/`).
