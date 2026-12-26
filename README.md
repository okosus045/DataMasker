# DataMasker

**Preview 0.1.0** — [Download the complete source tree (ZIP)](DataMasker-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


[Русский](README.ru.md)

**Remove or replace selected CSV/TSV columns before sharing a copy.** DataMasker inspects the chosen local table, lets you select columns by position, previews the plan with **synthetic examples rather than real rows**, and streams a new masked file. No uploads, source modifications or automatic sharing.

This is column-scoped masking, **not guaranteed anonymization**. Unselected columns, headers, row count and row order may still identify people. Review the intended destination and all remaining data before sharing.

## Native desktop app

Python 3.10+ and Tk are needed for the GUI (included by typical Windows Python installations; Linux may require its distribution's Tk package).

```sh
python gui.py
```

1. Select the CSV/TSV, encoding/delimiter and whether it has a header. Run **Inspect columns and count rows**.
2. Select column positions (multi-select supported) and choose **Redact**, **Drop**, **Row ID** or **Keep**. Header names are hidden by default; reveal them locally only by explicit confirmation if needed to identify columns.
3. Generate a synthetic preview. It shows generic sample values and selected transformations, plus real aggregate counts and verified projected output bytes. It never displays actual source row values.
4. Review the remaining columns and formula warnings, choose a **new output file**, and export. The source and exact preview bytes are checked again. Cancellation is supported. A separate aggregate report can be saved explicitly. No HTML or browser UI.

## CLI (standard library only)

```sh
python datamasker.py inspect --file input.csv
python datamasker.py preview --file input.csv --redact 1,3 --drop 2 --row-id 4
python datamasker.py export --file input.csv --redact 1,3 --drop 2 --row-id 4 --output masked.csv
```

Columns are **1-based positions**. Repeat action options or pass comma-separated positions. Selecting the same column for multiple actions is refused, as is dropping all columns or making a plan with no selected action.

| Action | Data values |
|---|---|
| `--redact N` | Replace all selected cells with `[REDACTED]`, including empty cells. |
| `--drop N` | Remove the complete selected column (header included). |
| `--row-id N` | Replace values with `ROW-000001`, `ROW-000002`, etc., sequentially by data record order. All ID columns in the same row receive that row's ID. Not derived from a source value, hash, identity, or stable cross-table person ID. |

Selected retained header names are replaced by neutral labels (`COLUMN_N_REDACTED` / `COLUMN_N_ROW_ID`) by default. `--keep-selected-headers` explicitly retains their original names and may retain private information. `inspect --reveal-headers` explicitly prints the chosen source header values to stdout; don't use it for reports intended for sharing.

- Source options: `--encoding auto|utf-8|utf-8-sig|utf-16|utf-16-le|utf-16-be|utf-32|cp1251|cp1252|latin-1`; `--delimiter auto|comma|tab|semicolon|pipe`; `--no-header`; `--max-rows` (default 200,000 logical records).
- Output format: `--out-delimiter same|comma|tab|semicolon|pipe`, UTF-8 BOM by default (`--no-bom` disables it). Possible spreadsheet formulas are escaped by default; `--preserve-formulas` explicitly keeps them.
- `inspect` and `preview` output aggregate JSON; `export` creates a new file and returns the aggregate report. Exit `0` success/plan ready; `1` ragged input/blocked preview; `2` argument, input, plan or export error; `130` keyboard cancellation.

## Safety and limitations

- Exact source column count is required for every logical record. Ragged rows are counted, but export is refused to avoid shifting the selected positions or accidentally leaking fields. The standard CSV parser handles double quotes and quoted multiline fields; output quotes every field with CRLF record separators. Input BOM/UTF-8/delimiter detection is sample-based; choose a known format for ambiguous or legacy data. No automatic discovery of private columns.
- Formula-like prefixes (`=`, `+`, `-`, `@`, full-width counterparts and leading whitespace/control patterns) are counted conservatively, including some ordinary negative numbers. By default retained flagged output values receive an apostrophe and are quoted; this intentionally changes these values, including headers. Preserve mode warns instead. This is a mitigation, **not a guarantee about every spreadsheet/importer**. DataMasker never executes formulas.
- Reports contain aggregate counts, selected positions/actions and up to 3 synthetic example rows (20 output columns shown). No original header text, row values, original path or internal output digest is included by default. Synthetic examples are not sampled from source rows. Header reveal and explicit export can contain real private data; review before sharing.
- Row IDs do not hash or encode original values and do not provide stable linkage for repeat person values. Reordering source records changes the association between positions and generated IDs. Linkability through untouched values/order remains possible. Internal whole-output SHA-256 is only for matching the preview and never published or used for IDs.
- Export rescans source, compares metadata, exact serialized-byte digest and aggregate plan, stages the new file and verifies output. It publishes via a no-overwrite hard link where supported or an exclusive new-file copy otherwise. The fallback is not atomic; on errors/cancel it attempts to remove only its own partial file when identity is verified. Reports cleanup problems if an incomplete/staging file may remain. Power loss may leave temporary data; destination/storage is chosen by you. Close applications writing the source before exporting.
- Limits: source 128 MiB, projected output 512 MiB, 1 MiB parsed field, 16 MiB encoded record, 1,024 fields per record, user-configurable record limit (default 200,000). Preview performs no persistent writes. This is not a full data-loss-prevention or statistical anonymization system.

## Ambiguous delimiter safety

If more than one candidate delimiter gives a consistently multi-column sample, the tool requires an explicit source delimiter before masking/splitting/export as appropriate. A wrong delimiter can turn quoted multiline cells into additional records; a larger sample-record count is not proof of the correct dialect. Choose the actual source delimiter and repeat inspection/preview.

## Tests

```sh
python -m unittest discover -s tests -v
```

29 tests: Linux/Python 3.12 **28 passed**, one native-window smoke test skipped (cloud has no display). Real CLI and synthetic tables cover masks, dropped fields, deterministic row IDs, neutral headers, formula policies, quoted multiline values, encoding, ragged rejection, private-value-free reports, digest/source-change checks, cancellation and no-overwrite publication. Windows/macOS GUI and rendering have not been verified here; CI matrix included.

MIT.

**Windows UI QA:** hidden Tk 9.0 window creation and natural size check passed after layout adjustment (1153×914 → 1049×724). The window has not been visually inspected on screen.
