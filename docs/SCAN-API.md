# JagaPC Scan CLI — contract

Headless scan for other tools (MangCopy scan-while-copy first). Same
pipeline as the GUI: local rules + signature-pack hashes + Authenticode
publisher recognition + the user's trust list. No GUI opens, nothing is
uploaded, no telemetry.

## Usage

```
jagapc scan <path>... [--json]
jagapc scan --stdin-paths [--json | --json-lines]
```

- `jagapc` is the installed `JagaPC.exe`
  (`%LOCALAPPDATA%\JagaPC\JagaPC.exe` per-user install).
- Paths may be files or folders (folders scan recursively).
- `--stdin-paths`: one path per line on stdin (batch mode; avoids
  process-startup cost per file).
- `--json`: one JSON document at the end.
- `--json-lines`: one JSON object per path, flushed as each finishes
  (streaming; best for copy progress UIs).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean — everything `aman` |
| 1 | Caution — worst verdict `hati_hati` |
| 2 | Danger — worst verdict `berbahaya` |
| 3 | Usage / IO error (e.g. path not found) |

With multiple paths the exit code is the worst verdict; an IO error
only surfaces as 3 when nothing worse was found.

## JSON shape

`--json`:

```json
{
  "tool": "jagapc",
  "version": "0.6.2",
  "exit_code": 2,
  "results": [
    {
      "path": "E:\\invoice.pdf.exe",
      "verdict": "berbahaya",
      "exit_code": 2,
      "scanned_files": 1,
      "danger": 1,
      "caution": 0,
      "known_publisher": 0,
      "findings": [
        {
          "path": "E:\\invoice.pdf.exe",
          "name": "invoice.pdf.exe",
          "verdict": "berbahaya",
          "rule_id": "double_extension",
          "reason_code": "reason.doubleExtension",
          "detector": "jagapc",
          "sha256": "…"
        }
      ]
    }
  ]
}
```

`--json-lines` emits each `results[]` element as its own line.
Errors: `{"path": "…", "error": "…", "exit_code": 3}`.

Verdicts: `aman` | `hati_hati` | `berbahaya`. `reason_code` is an
i18n key in JagaPC's `src/i18n/*.json` (`reason.*`); `rule_id` is the
stable machine identifier. Findings the user marked **Percaya**
(trusted by SHA-256) are filtered out. Files with a valid Authenticode
publisher signature never produce unknown-program caution; they are
counted in `known_publisher`.

## Notes for integrators

- The signature pack and trust list are read from JagaPC's app data
  (`%APPDATA%\net.mangdev.jagapc`); override with `JAGAPC_DATA_DIR`.
  If JagaPC was never run, builtin signatures still apply.
- Hash matching is capped at 64 MB per file (rules apply at any size).
- The optional ClamAV engine is **not** invoked by the CLI (deep scan
  stays a GUI action); CLI verdicts are rules + hash pack + publisher.
- Stability: exit codes, verdict strings, and JSON field names above
  are the contract; new fields may be added.
- **No console window**: spawn with piped stdout/stdin (and, on
  Windows, `CREATE_NO_WINDOW` in `STARTUPINFO`/process creation flags)
  and JagaPC stays invisible — it only attaches to a parent console
  for a human running it interactively in a terminal, and never
  allocates a console of its own. Danger verdicts are also written to
  JagaPC's audit log (`cli_danger`), so blocks show in the GUI
  history (Karantina → Catatan Terakhir).


## TOCTOU note for integrators

A verdict is bound to the file content at scan time (findings carry
`sha256`). If the source file changes between scan and copy, rescan
before landing it — JagaPC's own quarantine action re-hashes and
aborts plainly on mismatch, and copy gates should do the same.
