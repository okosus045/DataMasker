mod common;
mod decode;
use common::*;
pub use common::{formula_risky, DELIMITERS, ENCODINGS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    io::Write,
    path::Path,
    sync::atomic::AtomicBool,
};
pub type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputOptions {
    pub encoding: String,
    pub delimiter: String,
    pub header: bool,
    pub max_rows: usize,
}
impl Default for InputOptions {
    fn default() -> Self {
        Self {
            encoding: "auto".into(),
            delimiter: "auto".into(),
            header: true,
            max_rows: 200_000,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub actions: Vec<(usize, String)>,
    pub output_delimiter: String,
    pub bom: bool,
    pub escape_formulas: bool,
    pub keep_selected_headers: bool,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            actions: vec![],
            output_delimiter: "same".into(),
            bom: true,
            escape_formulas: true,
            keep_selected_headers: false,
        }
    }
}
#[derive(Clone, Debug)]
pub struct Scan {
    pub report: Value,
    pub headers: Option<Vec<String>>,
    signature: Signature,
    digest: Option<String>,
    pub options: InputOptions,
    pub policy: Option<Policy>,
}
fn validate_policy(p: &Policy, width: usize) -> Result<BTreeMap<usize, String>> {
    if p.actions.is_empty() {
        return Err("Select at least one column to redact, drop or replace with row IDs".into());
    }
    if p.output_delimiter != "same" {
        delim(&p.output_delimiter)?;
    }
    let mut map = BTreeMap::new();
    for (i, a) in &p.actions {
        if *i == 0 || *i > width || !matches!(a.as_str(), "redact" | "drop" | "row-id") {
            return Err("Invalid column index or masking action".into());
        }
        if map.insert(*i, a.clone()).is_some() {
            return Err("A column has multiple masking actions".into());
        }
    }
    if map.values().filter(|a| a.as_str() == "drop").count() == width {
        return Err("At least one output column must remain".into());
    }
    Ok(map)
}
fn transform(
    row: &[String],
    mapping: &BTreeMap<usize, String>,
    data_index: usize,
    header: bool,
    p: &Policy,
) -> (Vec<String>, usize) {
    let mut values = vec![];
    for (i, original) in row.iter().enumerate() {
        let i = i + 1;
        let action = mapping.get(&i).map(String::as_str).unwrap_or("keep");
        if action == "drop" {
            continue;
        }
        let value = if header {
            if action != "keep" && !p.keep_selected_headers {
                format!(
                    "COLUMN_{i}_{}",
                    if action == "redact" {
                        "REDACTED"
                    } else {
                        "ROW_ID"
                    }
                )
            } else {
                original.clone()
            }
        } else if action == "redact" {
            "[REDACTED]".into()
        } else if action == "row-id" {
            format!("ROW-{data_index:06}")
        } else {
            original.clone()
        };
        values.push(value);
    }
    let flags = values.iter().filter(|v| formula_risky(v)).count();
    if p.escape_formulas {
        for v in &mut values {
            if formula_risky(v) {
                v.insert(0, '\'');
            }
        }
    }
    (values, flags)
}
fn synthetic(width: usize, m: &BTreeMap<usize, String>) -> Value {
    let cols = (1..=width)
        .filter(|i| m.get(i).is_none_or(|a| a != "drop"))
        .collect::<Vec<_>>();
    let headings = cols
        .iter()
        .take(20)
        .map(|i| {
            format!(
                "Column {i} ({})",
                m.get(i).map(String::as_str).unwrap_or("keep")
            )
        })
        .collect::<Vec<_>>();
    let rows = (1..=3)
        .map(|r| {
            cols.iter()
                .take(20)
                .map(|i| match m.get(i).map(String::as_str) {
                    Some("redact") => "[REDACTED]".into(),
                    Some("row-id") => format!("ROW-{r:06}"),
                    _ => format!("SAMPLE_C{i}_R{r}"),
                })
                .collect::<Vec<String>>()
        })
        .collect::<Vec<_>>();
    json!({"label":"Synthetic example only — not actual source rows or headers.","columns":headings,"rows":rows,"truncated_columns":cols.len().saturating_sub(20)})
}
fn scan_impl(
    path: &Path,
    o: &InputOptions,
    p: Option<&Policy>,
    mut output: Option<&mut File>,
    c: Option<&AtomicBool>,
) -> Result<Scan> {
    if !(1..=1_000_000).contains(&o.max_rows) || !ENCODINGS.contains(&o.encoding.as_str()) {
        return Err("Invalid input options".into());
    }
    let (text, encoding, signature, source_bytes) = read_source(path, &o.encoding, MAX_INPUT, c)?;
    let (delimiter, mut notes) = mask_delimiter(&text, path, &o.delimiter, c)?;
    let mut output_delimiter = String::new();
    let mut map = BTreeMap::new();
    let mut n = 0usize;
    let mut width = 0;
    let mut data_rows = 0;
    let mut ragged = 0;
    let mut issues = vec![];
    let mut source_formula = 0;
    let mut output_formula = 0;
    let mut output_escaped = 0;
    let mut bytes_out = 0u64;
    let mut redacted = 0;
    let mut dropped = 0;
    let mut ids = 0;
    let mut headers = None;
    let mut header_duplicates = 0;
    let mut hash = Sha256::new();
    let mut add = |data: &[u8]| -> Result<()> {
        bytes_out += data.len() as u64;
        if bytes_out > MAX_TOTAL {
            return Err("Projected output exceeds 512 MiB".into());
        }
        hash.update(data);
        if let Some(f) = output.as_deref_mut() {
            f.write_all(data).map_err(|_| "Cannot write output")?;
        }
        Ok(())
    };
    records(&text, delim(&delimiter)?, None, c, |row, line| {
        check(c)?;
        n += 1;
        if n > o.max_rows {
            return Err("Record limit reached; no complete plan/export".into());
        }
        if n == 1 {
            width = row.len();
            if width == 0 {
                return Err("First record must have 1–1,024 fields".into());
            }
            if let Some(p) = p {
                map = validate_policy(p, width)?;
                output_delimiter = if p.output_delimiter == "same" {
                    delimiter.clone()
                } else {
                    p.output_delimiter.clone()
                };
                if p.bom {
                    add(&[0xef, 0xbb, 0xbf])?;
                }
            }
        }
        source_formula += row.iter().filter(|v| formula_risky(v)).count();
        if o.header && n == 1 {
            headers = Some(row.clone());
            if let Some(p) = p {
                let (r, flags) = transform(&row, &map, 0, true, p);
                output_formula += flags;
                if p.escape_formulas {
                    output_escaped += flags;
                }
                header_duplicates = r.len() - r.iter().collect::<HashSet<_>>().len();
                add(&serialize(&r, delim(&output_delimiter)?, false)?.0)?;
            }
            return Ok(());
        }
        data_rows += 1;
        if row.len() != width {
            ragged += 1;
            if issues.len() < 100 {
                issues.push(json!({"record":n,"physical_line_end":line,"expected":width,"actual":row.len()}));
            }
            return Ok(());
        }
        if let Some(p) = p {
            let (r, flags) = transform(&row, &map, data_rows, false, p);
            output_formula += flags;
            if p.escape_formulas {
                output_escaped += flags;
            }
            redacted += map.values().filter(|v| v.as_str() == "redact").count();
            dropped += map.values().filter(|v| v.as_str() == "drop").count();
            ids += map.values().filter(|v| v.as_str() == "row-id").count();
            add(&serialize(&r, delim(&output_delimiter)?, false)?.0)?;
        }
        Ok(())
    })?;
    if n == 0 {
        return Err("Input contains no logical records".into());
    }
    if sig(&metadata(path)?) != signature {
        return Err("Source changed during scanning; retry".into());
    }
    if ragged > 0 {
        notes.push("Uneven data record lengths detected. Export is blocked; selected columns cannot be applied reliably.".into());
    }
    if let Some(p) = p {
        notes.push("Only selected columns are masked. Untouched values, headers, row count and row order can still identify people. This is not guaranteed anonymization.".into());
        if ids > 0 {
            notes.push("Row IDs are sequential by data-row order, not value hashes or stable person identifiers.".into());
        }
        if output_formula > 0 {
            notes.push(if p.escape_formulas{"Formula-like output cells will be prefixed with an apostrophe. This changes those cells."}else{"Formula-like output cells will be preserved. Treat untrusted spreadsheet data cautiously."}.into());
        }
        if header_duplicates > 0 {
            notes.push(
                "Output has repeated header names; column positions remain deterministic.".into(),
            );
        }
        if p.keep_selected_headers {
            notes.push(
                "Selected source header names explicitly preserved; they may contain private data."
                    .into(),
            );
        }
    }
    let mut report = json!({"version":"0.2.0","source_bytes":source_bytes,"input_encoding":encoding,"input_delimiter":delimiter,"header":o.header,"records":n,"data_rows":data_rows,"source_columns":width,"ragged_rows":ragged,"ragged_issues":issues,"ragged_issues_truncated":ragged>issues.len(),"formula_like_source_cells":source_formula,"plan_ready":p.is_some()&&ragged==0,"notes":notes,"privacy":"Aggregate diagnostics and synthetic examples only; no source headers, row values, paths or private fingerprints."});
    if let Some(p) = p {
        let conceal = |v: usize| if ragged > 0 { Value::Null } else { json!(v) };
        let extra = json!({"actions":map.iter().map(|(i,a)|json!({"column":i,"action":a})).collect::<Vec<_>>(),"output_columns":width-map.values().filter(|v|v.as_str()=="drop").count(),"output_delimiter":output_delimiter,"output_encoding":if p.bom{"utf-8-sig"}else{"utf-8"},"output_bytes":if ragged>0{Value::Null}else{json!(bytes_out)},"redacted_data_cells":conceal(redacted),"dropped_data_cells":conceal(dropped),"row_id_data_cells":conceal(ids),"formula_like_output_cells":conceal(output_formula),"formula_cells_escaped":conceal(output_escaped),"formula_policy":if p.escape_formulas{"escape"}else{"preserve"},"keep_selected_headers":p.keep_selected_headers,"duplicate_output_headers":header_duplicates,"synthetic_preview":synthetic(width,&map)});
        report
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
    }
    Ok(Scan {
        report,
        headers,
        signature,
        digest: if p.is_some() && ragged == 0 {
            Some(format!("{:x}", hash.finalize()))
        } else {
            None
        },
        options: o.clone(),
        policy: p.cloned(),
    })
}
pub fn scan(
    path: &Path,
    o: &InputOptions,
    p: Option<&Policy>,
    c: Option<&AtomicBool>,
) -> Result<Scan> {
    scan_impl(path, o, p, None, c)
}
pub fn export(
    path: &Path,
    dest: &Path,
    o: &InputOptions,
    p: &Policy,
    expected: Option<&Scan>,
    c: Option<&AtomicBool>,
) -> Result<Value> {
    let own;
    let expected = if let Some(s) = expected {
        s
    } else {
        own = scan(path, o, Some(p), c)?;
        &own
    };
    if expected.options != *o
        || expected.policy.as_ref() != Some(p)
        || expected.signature != sig(&metadata(path)?)
    {
        return Err("Source or policy changed since preview; generate a new preview".into());
    }
    if expected.report["plan_ready"] != true {
        return Err(
            "Uneven record lengths detected; export refused to prevent column misalignment".into(),
        );
    }
    publish_verified(dest, c, |f| {
        let a = scan_impl(path, o, Some(p), Some(f), c)?;
        if a.signature != expected.signature
            || a.report != expected.report
            || a.digest != expected.digest
        {
            return Err("Encoded output differs from verified preview".into());
        }
        let n = a.report["output_bytes"]
            .as_u64()
            .ok_or("Missing output length")?;
        let hash = a.digest.ok_or("Missing output digest")?;
        Ok((a.report, n, hash))
    })
}
pub fn save_report(dest: &Path, report: &Value) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|_| "Cannot create new report")?;
    serde_json::to_writer_pretty(&mut f, report).map_err(|_| "Cannot write report")?;
    f.write_all(b"\n").map_err(|_| "Cannot write report".into())
}

#[cfg(test)]
mod private_tests {
    use super::*;
    #[test]
    fn same_size_digest_detected() {
        let d = tempfile::tempdir().unwrap();
        let source = d.path().join("source.csv");
        let dest = d.path().join("new.csv");
        std::fs::write(&source, b"a,b\nx,y\n").unwrap();
        let o = InputOptions {
            delimiter: "comma".into(),
            ..InputOptions::default()
        };
        let p = Policy {
            actions: vec![(1, "redact".into())],
            ..Policy::default()
        };
        let mut expected = scan(&source, &o, Some(&p), None).unwrap();
        std::fs::write(&source, b"a,b\nx,z\n").unwrap();
        expected.signature = sig(&metadata(&source).unwrap());
        assert!(export(&source, &dest, &o, &p, Some(&expected), None)
            .unwrap_err()
            .contains("differs"));
        assert!(!dest.exists());
    }
}
