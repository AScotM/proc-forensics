# proc-forensics 2.1.0

Read-only Linux process dossier and snapshot comparison utility. Standard library only; Go 1.27 module target. GPL-3.0-or-later.

## Build

```sh
go build -o proc-forensics .
go test ./...
```

## Examples

```sh
./proc-forensics self
sudo ./proc-forensics --audit --fds --maps --threads --tree 1
./proc-forensics --json --watch 2s --count 5 self
sudo ./proc-forensics --save baseline.json 1
sudo ./proc-forensics --compare baseline.json 1
```

Arguments are withheld by default; `--env` exposes names with values redacted except LANG. `--reveal-secrets` explicitly exposes arguments and environment values (with `--env`). Paths and other metadata can still be sensitive. Output files use mode 0600. Do not share raw dossiers without reviewing them.

Collection records boot ID, PID namespace and process start ticks. Older snapshots lacking these identifiers cannot establish same-process identity. Availability flags distinguish selected missing metrics from zeros; not all fields have individual validity flags. PSS and private memory are collected from smaps_rollup when available. Procfs collection is not atomic; process changes during sampling remain possible. Alternate procfs roots use the collector's native byte order and host account resolution. Clock ticks default to 100; override with --ticks if needed. UDP states are raw hexadecimal codes.

Watch output is JSON Lines with --json. Human watch output remains compact. Audit findings are contextual observations, not proof of compromise.
