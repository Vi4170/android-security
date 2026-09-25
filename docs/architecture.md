# Architecture

All code lives under `src/android_security_lab/`. Each package has one job.

| Package         | Role                                                          | Status      |
|-----------------|---------------------------------------------------------------|-------------|
| `device`        | Locate adb, discover devices, parse adb output                | implemented |
| `authorization` | Scope/authorization record per target device                  | placeholder |
| `config`        | Paths and defaults                                            | placeholder |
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
- **Authorization comes first.** Later acquisition and analysis modules will
  refuse to run against a device without an authorization record in scope.
  Intrusive steps will need explicit confirmation.
- **Evidence stays local.** `data/` is git-ignored.
