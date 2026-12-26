# DataMasker 0.2.0 — Rust native port
[Русский](README.ru.md)
Remove or replace selected CSV/TSV columns before sharing a copy. Native egui GUI and CLI, no Python runtime, uploads, original edits, or automatic sharing. **Column-scoped masking is not guaranteed anonymization.** Untouched columns, headers, order and counts may still identify people.

Rust stable/Cargo; dependencies at build time, offline runtime.
```sh
cargo run
cargo run --no-default-features -- inspect --file input.csv
cargo run --no-default-features -- preview --file input.csv --redact 1,3 --drop 2 --row-id 4
cargo run --no-default-features -- export --file input.csv --redact 1,3 --drop 2 --row-id 4 --output masked.csv
cargo test --no-default-features --locked
```
GUI: select format, inspect column positions, optionally reveal headers locally, choose each column's keep/redact/drop/row-id action, generate synthetic-only preview, confirm original delimiter and remaining values, export new file. Save aggregate report separately. Cancellation in GUI and CLI Ctrl-C (130). No actual source data rows in preview.

1-based positions, repeat/comma-separated actions. Redact replaces all selected data cells with [REDACTED], drop removes whole column, row-id creates ROW-000001 etc by row order (not person identifiers or hashes). Selected retained header names replaced with COLUMN_N_REDACTED / COLUMN_N_ROW_ID unless explicit --keep-selected-headers. --reveal-headers on inspect explicitly shows header text locally; default reports no original paths, headers, row values or hashes. Duplicate selected actions and dropping all columns rejected. Ragged rows counted and block export. Strict quoted multiline parser; competing plausible delimiters require explicit choice. Auto UTF BOM/UTF-8; explicit UTF-16 LE/BE, UTF-32, CP1251, CP1252, Latin-1. --no-header, --max-rows, --out-delimiter same|comma|tab|semicolon|pipe, --no-bom, --preserve-formulas. Default output quote-all UTF-8 BOM CRLF and apostrophe-escape formula-like retained cells (including full-width prefixes/leading controls); preserve explicit. Not a universal spreadsheet sanitizer.

Limits 128 MiB source, 512 MiB output, 1 MiB parsed field, 16 MiB encoded record, 1024 columns, 200k logical records default (1M maximum). Decoded input text held in bounded memory, processing rows incrementally. Export re-scans and verifies metadata, exact serialized-byte digest and aggregate preview. Stage in chosen destination folder; exclusively create new output, copy, read back and verify hash/length. Non-atomic copy. Retained handles verify identity before best-effort cleanup; unknown/foreign paths not intentionally removed. Cancellation, failures, OS restrictions can leave partial/staging files. Use stable trusted folders, not hardened against malicious concurrent filesystem edits. Review before sharing. CLI 0 success/ready, 1 ragged/blocked preview, 2 error, 130 cancellation.
MIT. Linux synthetic tests include actual CLI; desktop visual interaction and Windows/macOS unverified.

Verified Linux: 28/28 synthetic core and CLI checks passed (including foreign-file preservation). Representative original Python CLI JSON parity verified except version.

Default egui GUI feature passed Linux cargo check; live desktop interaction remains unverified.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](DataMasker-0.2.0-native-source.zip)
