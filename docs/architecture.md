# Architecture

All code lives under `src/android_security_lab/`. Each package has one job.

| Package         | Role                                                          | Status      |
|-----------------|---------------------------------------------------------------|-------------|
| `device`        | Locate adb, discover devices, parse adb output                | implemented |
| `authorization` | Target enrollment, authorization state, scope, gate, audit    | implemented |
| `config`        | Paths and defaults (data directory)                           | implemented |
| `acquisition`   | Collect accessible artifacts from authorized devices          | placeholder |
| `evidence`      | Local store: SHA-256, timestamps, provenance, SQLite index    | placeholder |
| `analysis`      | Static/dynamic analysis modules                               | placeholder |
| `reporting`     | Structured assessment reports                                 | placeholder |
| `cli.py`        | argparse front end (`python -m android_security_lab ...`)     | implemented |

## Principles

- **Parsers are pure functions.** adb output is parsed without running adb, so
  parsers can be tested against recorded output with no device attached.
- **The adb boundary is narrow.** adb is only called with fixed argument lists,
  never through a shell and never with user-supplied commands, and always
  with a timeout.
- **Authorization comes first.** Every acquisition and analysis module must
  call `authorization.authorize_operation(store, target_id, operation)` and
  stop unless it returns `AUTHORIZED`. The gate checks that the target exists,
  is `authorized`, is within its validity window, and that the operation is in
  its scope. Every decision is written to the audit log. Intrusive steps will
  also need explicit confirmation.
- **Discovered device != authorized target.** `device list` only reports
  whether a serial is enrolled; it never creates or authorizes a target.

## Authorization model

`authorization/store.py` keeps targets in SQLite (`data/targets.sqlite`). The
schema is versioned with `PRAGMA user_version`, and migrations are append-only.

```
add --> pending --authorize--> authorized --(expires_at passes)--> expired
                                   ^                                  |
                                   +------ authorize (renew) ---------+
pending | authorized | expired --revoke--> revoked (final; re-enroll as a new target)
```

- Authorizing needs an expiry no more than 365 days away and at least one
  operation. The CLI asks you to type the target ID to confirm.
- All times are stored in UTC. Times without a timezone are rejected.
- Only one enrollment per serial can be active at a time (a partial unique
  index). Revoked rows stay in the table as history.
- `audit_log` is append-only: triggers reject UPDATE and DELETE. Values
  supplied by the caller are escaped before they are logged.
- **Evidence stays local.** `data/` is git-ignored.
