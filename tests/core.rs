use datamasker::*;
use std::{fs, path::PathBuf, sync::atomic::AtomicBool};
struct Fixture {
    _d: tempfile::TempDir,
    p: PathBuf,
    out: PathBuf,
}
impl Fixture {
    fn new(text: &str) -> Self {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("source.csv");
        let out = d.path().join("masked.csv");
        fs::write(&p, text).unwrap();
        Self { _d: d, p, out }
    }
    fn scan(&self, p: Option<&Policy>) -> Scan {
        scan(&self.p, &opts(), p, None).unwrap()
    }
    fn export(&self, p: &Policy) -> serde_json::Value {
        export(&self.p, &self.out, &opts(), p, None, None).unwrap()
    }
}
fn opts() -> InputOptions {
    InputOptions {
        delimiter: "comma".into(),
        ..InputOptions::default()
    }
}
fn policy(a: &[(usize, &str)]) -> Policy {
    Policy {
        actions: a.iter().map(|(i, a)| (*i, a.to_string())).collect(),
        ..Policy::default()
    }
}
#[test]
fn inspect_privacy() {
    let f = Fixture::new("PRIVATE_HEADER,v\nPRIVATE_VALUE,x\n");
    let s = f.scan(None);
    assert!(!s.report.to_string().contains("PRIVATE"));
    assert_eq!(s.report["source_columns"], 2);
    assert_eq!(s.headers.unwrap()[0], "PRIVATE_HEADER");
}
#[test]
fn combined() {
    let f = Fixture::new("name,secret,person,keep\nAlice,PRIVATE,alice,ok\nBob,PRIVATE,bob,yes\n");
    let before = fs::read(&f.p).unwrap();
    let p = policy(&[(1, "redact"), (2, "drop"), (3, "row-id")]);
    let r = f.export(&p);
    let v = fs::read_to_string(&f.out).unwrap();
    assert!(v.contains("COLUMN_1_REDACTED"));
    assert!(v.contains("ROW-000002"));
    assert!(!v.contains("PRIVATE"));
    assert!(!v.contains("Alice"));
    assert_eq!(fs::read(&f.p).unwrap(), before);
    assert_eq!(r["output_columns"], 3);
}
#[test]
fn ids_by_order() {
    let f = Fixture::new("id,v\nsame,a\nsame,b\n");
    let p = policy(&[(1, "row-id")]);
    f.export(&p);
    let v = fs::read_to_string(f.out).unwrap();
    assert!(v.contains("ROW-000001"));
    assert!(v.contains("ROW-000002"));
}
#[test]
fn no_header() {
    let f = Fixture::new("secret,a\nother,b\n");
    let o = InputOptions {
        header: false,
        ..opts()
    };
    let p = policy(&[(1, "redact")]);
    let r = export(&f.p, &f.out, &o, &p, None, None).unwrap();
    assert_eq!(r["data_rows"], 2);
    assert!(!fs::read_to_string(f.out).unwrap().contains("secret"));
}
#[test]
fn header_explicit() {
    let f = Fixture::new("PRIVATE,v\nx,y\n");
    let mut p = policy(&[(1, "redact")]);
    p.keep_selected_headers = true;
    f.export(&p);
    assert!(fs::read_to_string(f.out).unwrap().contains("PRIVATE"));
}
#[test]
fn formula_escape() {
    let f = Fixture::new("secret,v\nPRIVATE,=SUM(A1)\n");
    let p = policy(&[(1, "redact")]);
    let r = f.export(&p);
    assert_eq!(r["formula_cells_escaped"], 1);
    assert!(fs::read_to_string(f.out).unwrap().contains("'=SUM(A1)"));
}
#[test]
fn formula_preserve() {
    let f = Fixture::new("secret,v\nPRIVATE,=SUM(A1)\n");
    let mut p = policy(&[(1, "redact")]);
    p.escape_formulas = false;
    let r = f.export(&p);
    assert_eq!(r["formula_cells_escaped"], 0);
    assert!(!fs::read_to_string(f.out).unwrap().contains("'=SUM(A1)"));
}
#[test]
fn ambiguous() {
    let f=Fixture::new("name;label,secret\nalice,\"PRIVATE_ONE;part1\nPRIVATE_TWO;part2\"\nbob,\"PRIVATE_THREE;part3\nPRIVATE_FOUR;part4\"\n");
    let p = policy(&[(2, "redact")]);
    assert!(scan(&f.p, &InputOptions::default(), Some(&p), None)
        .unwrap_err()
        .contains("Multiple plausible"));
    f.export(&p);
    assert!(!fs::read_to_string(f.out).unwrap().contains("PRIVATE"));
}
#[test]
fn formula_patterns() {
    for v in ["=X", "+X", "-2", "@x", " ＝x", "\u{200b}=x", "\tfoo"] {
        assert!(formula_risky(v));
    }
    assert!(!formula_risky("ordinary"));
}
#[test]
fn ragged_blocked() {
    let f = Fixture::new("a,b\nx\n");
    let p = policy(&[(1, "redact")]);
    let s = f.scan(Some(&p));
    assert_eq!(s.report["ragged_rows"], 1);
    assert_eq!(s.report["plan_ready"], false);
    assert!(export(&f.p, &f.out, &opts(), &p, Some(&s), None).is_err());
    assert!(!f.out.exists());
}
#[test]
fn invalid_actions() {
    let f = Fixture::new("a,b\nx,y\n");
    for p in [
        policy(&[]),
        policy(&[(1, "drop"), (2, "drop")]),
        policy(&[(1, "redact"), (1, "row-id")]),
        policy(&[(3, "drop")]),
    ] {
        assert!(scan(&f.p, &opts(), Some(&p), None).is_err());
    }
}
#[test]
fn duplicate_headers() {
    let f = Fixture::new("a,a\nx,y\n");
    let p = policy(&[(2, "redact")]);
    f.export(&p);
    let v = fs::read_to_string(f.out).unwrap();
    assert!(v.contains("\"x\",\"[REDACTED]\""));
}
#[test]
fn duplicates_report() {
    let f = Fixture::new("a,a,b\nx,y,z\n");
    let r = f.scan(Some(&policy(&[(3, "redact")]))).report;
    assert_eq!(r["duplicate_output_headers"], 1);
}
#[test]
fn multiline() {
    let f = Fixture::new("secret,v\nPRIVATE,\"a\nb\"\n");
    let p = policy(&[(1, "redact")]);
    f.export(&p);
    assert!(fs::read_to_string(f.out).unwrap().contains("\"a\nb\""));
}
#[test]
fn utf16() {
    let f = Fixture::new("");
    let mut b = vec![0xff, 0xfe];
    for c in "имя\tv\nсекрет\t1\n".encode_utf16() {
        b.extend(c.to_le_bytes());
    }
    fs::write(&f.p, b).unwrap();
    let p = Policy {
        output_delimiter: "comma".into(),
        ..policy(&[(1, "redact")])
    };
    let r = export(&f.p, &f.out, &InputOptions::default(), &p, None, None).unwrap();
    assert_eq!(r["input_encoding"], "utf-16");
    assert_eq!(r["input_delimiter"], "tab");
}
#[test]
fn legacy() {
    let f = Fixture::new("");
    fs::write(&f.p, b"a,b\n\xff,1\n").unwrap();
    assert!(scan(&f.p, &opts(), None, None).is_err());
    assert!(scan(
        &f.p,
        &InputOptions {
            encoding: "cp1251".into(),
            ..opts()
        },
        None,
        None
    )
    .is_ok());
}
#[test]
fn synthetic() {
    let f = Fixture::new("PRIVATE_HEADER,v\nPRIVATE_VALUE,x\n");
    let r = f.scan(Some(&policy(&[(1, "redact")]))).report;
    assert!(!r.to_string().contains("PRIVATE"));
    assert!(r["synthetic_preview"]["rows"][0][0] == "[REDACTED]");
}
#[test]
fn existing() {
    let f = Fixture::new("a,b\nx,y\n");
    let p = policy(&[(1, "redact")]);
    fs::write(&f.out, b"keep").unwrap();
    assert!(export(&f.p, &f.out, &opts(), &p, None, None).is_err());
    assert_eq!(fs::read(&f.out).unwrap(), b"keep");
    assert!(export(&f.p, &f.p, &opts(), &p, None, None).is_err());
}
#[test]
fn stale() {
    let f = Fixture::new("a,b\nx,y\n");
    let p = policy(&[(1, "redact")]);
    let s = f.scan(Some(&p));
    fs::write(&f.p, b"a,b\nx,changed\n").unwrap();
    assert!(export(&f.p, &f.out, &opts(), &p, Some(&s), None).is_err());
    assert!(!f.out.exists());
}
#[test]
fn cancel() {
    let f = Fixture::new("a,b\nx,y\n");
    let p = policy(&[(1, "redact")]);
    let c = AtomicBool::new(true);
    assert!(export(&f.p, &f.out, &opts(), &p, None, Some(&c)).is_err());
    assert!(!f.out.exists());
}
#[test]
fn header_only() {
    let f = Fixture::new("a,b\n");
    let p = policy(&[(1, "redact")]);
    let r = f.export(&p);
    assert_eq!(r["data_rows"], 0);
    assert!(fs::read_to_string(f.out)
        .unwrap()
        .contains("COLUMN_1_REDACTED"));
}
#[test]
fn empty_and_malformed() {
    for v in ["", "a,b\nx,\"broken\n"] {
        let f = Fixture::new(v);
        assert!(scan(&f.p, &opts(), None, None).is_err());
    }
}
#[test]
fn limit() {
    let f = Fixture::new("a,b\nx,y\n");
    assert!(scan(
        &f.p,
        &InputOptions {
            max_rows: 1,
            ..opts()
        },
        None,
        None
    )
    .is_err());
}
#[test]
fn cli() {
    let f = Fixture::new("PRIVATE_HEADER,v\nPRIVATE_VALUE,x\n");
    let bin = env!("CARGO_BIN_EXE_datamasker");
    let out = std::process::Command::new(bin)
        .args(["preview", "--file", f.p.to_str().unwrap(), "--redact", "1"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("PRIVATE"));
    let out = std::process::Command::new(bin)
        .args([
            "export",
            "--file",
            f.p.to_str().unwrap(),
            "--redact",
            "1",
            "--output",
            f.out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!fs::read_to_string(f.out).unwrap().contains("PRIVATE"));
}
#[test]
fn reveal_cli() {
    let f = Fixture::new("PRIVATE_HEADER,v\nPRIVATE_VALUE,x\n");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_datamasker"))
        .args([
            "inspect",
            "--file",
            f.p.to_str().unwrap(),
            "--reveal-headers",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("PRIVATE_HEADER"));
    assert!(!s.contains("PRIVATE_VALUE"));
}
