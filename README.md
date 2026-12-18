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
| `apply`, `check`, `--only`, the verdict in `--state-dir` | not yet |

```text
cidp validate                      # in an infra checkout: configs/forge/forge-state.json and placement.json
cidp forbidden-list
cidp plan --secrets ~/agents/knowledge/secrets [--state-dir DIR]
```

Exit status: 0 done, 1 the run failed, 2 usage error or a mode not yet ported, 3 drift (`plan`).

`plan` sends GET requests only, one every 0.5 s, never follows a redirect, and takes the token as one value: from
`api_token` of `<secrets>/forgejo.yml` through sops, or from the file `<token-dir>/forgejo`. Nothing secret is printed.
Visibility is compared and reported, never written: the transport types of the write side have no such field.

## Build

`cidf` is a git dependency on a published revision (`Cargo.toml`); to build against a local cidf checkout, add a
`[patch."https://git.corbet.ch/corbet-forge/cidf"]` table in a config file that is not committed.

```text
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

## Licence

LGPL-3.0-only WITH LGPL-3.0-linking-exception (see `LICENSE` and `LICENSES/`).
