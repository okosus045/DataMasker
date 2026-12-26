use clap::{Args, Parser, Subcommand};
use datamasker::*;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
#[derive(Parser)]
#[command(version, about = "Local column-scoped masking with synthetic previews")]
struct Cli {
    #[command(subcommand)]
    operation: Option<Operation>,
    #[arg(long)]
    gui: bool,
}
#[derive(Subcommand)]
enum Operation {
    Inspect {
        #[command(flatten)]
        input: Input,
        #[arg(long)]
        reveal_headers: bool,
    },
    Preview {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        actions: Actions,
    },
    Export {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        actions: Actions,
        #[arg(long)]
        output: PathBuf,
    },
}
#[derive(Args)]
struct Input {
    #[arg(long)]
    file: PathBuf,
    #[arg(long, default_value = "auto")]
    encoding: String,
    #[arg(long, default_value = "auto")]
    delimiter: String,
    #[arg(long)]
    no_header: bool,
    #[arg(long, default_value_t = 200_000)]
    max_rows: usize,
}
impl Input {
    fn options(&self) -> InputOptions {
        InputOptions {
            encoding: self.encoding.clone(),
            delimiter: self.delimiter.clone(),
            header: !self.no_header,
            max_rows: self.max_rows,
        }
    }
}
#[derive(Args)]
struct Actions {
    #[arg(long)]
    redact: Vec<String>,
    #[arg(long)]
    drop: Vec<String>,
    #[arg(long)]
    row_id: Vec<String>,
    #[arg(long, default_value = "same")]
    out_delimiter: String,
    #[arg(long)]
    no_bom: bool,
    #[arg(long)]
    preserve_formulas: bool,
    #[arg(long)]
    keep_selected_headers: bool,
}
impl Actions {
    fn policy(&self) -> Result<Policy> {
        let mut actions = vec![];
        for (items, action) in [
            (&self.redact, "redact"),
            (&self.drop, "drop"),
            (&self.row_id, "row-id"),
        ] {
            for group in items {
                for item in group.split(',') {
                    actions.push((
                        item.trim().parse::<usize>().map_err(|_| {
                            "Column selections must be comma-separated 1-based integers"
                        })?,
                        action.into(),
                    ));
                }
            }
        }
        actions.sort();
        Ok(Policy {
            actions,
            output_delimiter: self.out_delimiter.clone(),
            bom: !self.no_bom,
            escape_formulas: !self.preserve_formulas,
            keep_selected_headers: self.keep_selected_headers,
        })
    }
}
fn run(a: Cli, c: &AtomicBool) -> Result<i32> {
    if a.gui || a.operation.is_none() {
        #[cfg(feature = "gui")]
        {
            ui::run()?;
            return Ok(0);
        }
        #[cfg(not(feature = "gui"))]
        {
            return Err("GUI feature not built".into());
        }
    }
    let (report, inspect) = match a.operation.unwrap() {
        Operation::Inspect {
            input,
            reveal_headers,
        } => {
            let s = scan(&input.file, &input.options(), None, Some(c))?;
            let mut r = s.report;
            if reveal_headers {
                eprintln!("Warning: source headers may contain personal data.");
                r["explicit_headers"] = serde_json::json!(s.headers);
            }
            (r, true)
        }
        Operation::Preview { input, actions } => {
            let p = actions.policy()?;
            (
                scan(&input.file, &input.options(), Some(&p), Some(c))?.report,
                false,
            )
        }
        Operation::Export {
            input,
            actions,
            output,
        } => {
            let p = actions.policy()?;
            (
                export(&input.file, &output, &input.options(), &p, None, Some(c))?,
                false,
            )
        }
    };
    if report["keep_selected_headers"] == true {
        eprintln!("Warning: selected header names were preserved by explicit request.");
    }
    if report["formula_policy"] == "preserve"
        && report["formula_like_output_cells"].as_u64().unwrap_or(0) > 0
    {
        eprintln!("Warning: formula-like output cells preserved.");
    }
    let status = if inspect {
        if report["ragged_rows"].as_u64().unwrap_or(0) > 0 {
            1
        } else {
            0
        }
    } else if report["plan_ready"] == true {
        0
    } else {
        1
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(status)
}
fn main() {
    let a = Cli::parse();
    let cancel = Arc::new(AtomicBool::new(false));
    let handler = cancel.clone();
    let _ = ctrlc::set_handler(move || handler.store(true, Ordering::Relaxed));
    match run(a, &cancel) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("DataMasker: {e}");
            std::process::exit(if cancel.load(Ordering::Relaxed) {
                130
            } else {
                2
            })
        }
    }
}
#[cfg(feature = "gui")]
mod ui {
    use super::*;
    use eframe::egui;
    use std::{sync::mpsc, thread};
    enum Done {
        Inspect(Result<Scan>),
        Preview(Result<Scan>),
        Export(Result<serde_json::Value>),
    }
    struct App {
        path: Option<PathBuf>,
        o: InputOptions,
        p: Policy,
        actions: Vec<String>,
        inspection: Option<Scan>,
        plan: Option<Scan>,
        reveal: bool,
        confirm: bool,
        status: String,
        work: Option<mpsc::Receiver<Done>>,
        cancel: Option<Arc<AtomicBool>>,
    }
    impl Default for App {
        fn default() -> Self {
            Self {
                path: None,
                o: InputOptions::default(),
                p: Policy::default(),
                actions: vec![],
                inspection: None,
                plan: None,
                reveal: false,
                confirm: false,
                status: "Choose a local CSV/TSV file.".into(),
                work: None,
                cancel: None,
            }
        }
    }
    impl App {
        fn invalidate(&mut self) {
            self.inspection = None;
            self.actions.clear();
            self.reveal = false;
            self.clear();
        }
        fn clear(&mut self) {
            self.plan = None;
            self.confirm = false;
        }
        fn worker(&mut self) -> (mpsc::Sender<Done>, Arc<AtomicBool>) {
            let (tx, rx) = mpsc::channel();
            let c = Arc::new(AtomicBool::new(false));
            self.cancel = Some(c.clone());
            self.work = Some(rx);
            (tx, c)
        }
    }
    impl eframe::App for App {
        fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
            if let Some(done) = self.work.as_ref().and_then(|r| r.try_recv().ok()) {
                self.work = None;
                self.cancel = None;
                match done {
                    Done::Inspect(Ok(s)) => {
                        self.actions = vec![
                            "keep".into();
                            s.report["source_columns"].as_u64().unwrap_or(0)
                                as usize
                        ];
                        self.inspection = Some(s);
                        self.status = "Choose column actions; confirm actual delimiter.".into()
                    }
                    Done::Preview(Ok(s)) => {
                        self.status = if s.report["plan_ready"] == true {
                            "Review synthetic preview; confirm intended source delimiter."
                        } else {
                            "Ragged rows block export."
                        }
                        .into();
                        self.plan = Some(s);
                    }
                    Done::Export(Ok(_)) => self.status = "Verified new masked file created.".into(),
                    Done::Inspect(Err(e)) | Done::Preview(Err(e)) | Done::Export(Err(e)) => {
                        self.status = e
                    }
                }
            }
            if self.work.is_some() {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading("DataMasker");
                ui.label(
                    "Position-scoped masking • Synthetic preview • Not guaranteed anonymization",
                );
                ui.separator();
                ui.add_enabled_ui(self.work.is_none(), |ui| {
                    let mut changed = false;
                    ui.horizontal(|ui| {
                        if ui.button("Choose table…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_file() {
                                self.path = Some(p);
                                changed = true;
                            }
                        }
                        if let Some(p) = &self.path {
                            ui.label(p.file_name().unwrap_or_default().to_string_lossy());
                        }
                        egui::ComboBox::from_label("Delimiter")
                            .selected_text(&self.o.delimiter)
                            .show_ui(ui, |ui| {
                                for n in
                                    std::iter::once("auto").chain(DELIMITERS.iter().map(|x| x.0))
                                {
                                    changed |= ui
                                        .selectable_value(&mut self.o.delimiter, n.into(), n)
                                        .changed();
                                }
                            });
                        egui::ComboBox::from_label("Encoding")
                            .selected_text(&self.o.encoding)
                            .show_ui(ui, |ui| {
                                for n in ENCODINGS {
                                    changed |= ui
                                        .selectable_value(&mut self.o.encoding, n.into(), n)
                                        .changed();
                                }
                            });
                    });
                    changed |= ui
                        .checkbox(&mut self.o.header, "First row is header")
                        .changed();
                    if changed {
                        self.invalidate();
                    }
                    if ui.button("Inspect columns").clicked() {
                        self.invalidate();
                        if let Some(p) = self.path.clone() {
                            let o = self.o.clone();
                            let (tx, c) = self.worker();
                            self.status = "Inspecting locally…".into();
                            thread::spawn(move || {
                                let _ = tx.send(Done::Inspect(scan(&p, &o, None, Some(&c))));
                            });
                        }
                    }
                    if self.inspection.is_some() {
                        let s = self.inspection.as_ref().unwrap();
                        ui.label(format!(
                            "{} columns • {} rows • separator: {}",
                            s.report["source_columns"],
                            s.report["data_rows"],
                            s.report["input_delimiter"]
                        ));
                        ui.checkbox(
                            &mut self.reveal,
                            "Reveal original headers locally (may contain personal data)",
                        );
                        let mut changed = false;
                        egui::ScrollArea::vertical()
                            .max_height(150.)
                            .show(ui, |ui| {
                                for (i, action) in self.actions.iter_mut().enumerate() {
                                    ui.horizontal(|ui| {
                                        ui.label(if self.reveal {
                                            s.headers
                                                .as_ref()
                                                .and_then(|v| v.get(i))
                                                .cloned()
                                                .unwrap_or_else(|| format!("Column {}", i + 1))
                                        } else {
                                            format!("Column {}", i + 1)
                                        });
                                        egui::ComboBox::from_id_salt(("action", i))
                                            .selected_text(action.as_str())
                                            .show_ui(ui, |ui| {
                                                for n in ["keep", "redact", "drop", "row-id"] {
                                                    changed |= ui
                                                        .selectable_value(action, n.into(), n)
                                                        .changed();
                                                }
                                            });
                                    });
                                }
                            });
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_label("Output delimiter")
                                .selected_text(&self.p.output_delimiter)
                                .show_ui(ui, |ui| {
                                    for n in std::iter::once("same")
                                        .chain(DELIMITERS.iter().map(|x| x.0))
                                    {
                                        changed |= ui
                                            .selectable_value(
                                                &mut self.p.output_delimiter,
                                                n.into(),
                                                n,
                                            )
                                            .changed();
                                    }
                                });
                            changed |= ui.checkbox(&mut self.p.bom, "BOM").changed();
                            changed |= ui
                                .checkbox(&mut self.p.escape_formulas, "Escape formulas")
                                .changed();
                            changed |= ui
                                .checkbox(
                                    &mut self.p.keep_selected_headers,
                                    "Keep selected original headers",
                                )
                                .changed();
                        });
                        if changed {
                            self.clear();
                        }
                        if ui.button("Synthetic preview").clicked() {
                            self.clear();
                            if let Some(p) = self.path.clone() {
                                self.p.actions = self
                                    .actions
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, a)| *a != "keep")
                                    .map(|(i, a)| (i + 1, a.clone()))
                                    .collect();
                                let o = self.o.clone();
                                let policy = self.p.clone();
                                let (tx, c) = self.worker();
                                self.status = "Measuring masked bytes…".into();
                                thread::spawn(move || {
                                    let _ = tx.send(Done::Preview(scan(
                                        &p,
                                        &o,
                                        Some(&policy),
                                        Some(&c),
                                    )));
                                });
                            }
                        }
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Save aggregate report…").clicked() {
                            if let Some(s) = self.plan.as_ref().or(self.inspection.as_ref()) {
                                if let Some(p) = rfd::FileDialog::new()
                                    .set_file_name("report.json")
                                    .save_file()
                                {
                                    self.status = save_report(&p, &s.report)
                                        .map(|_| "New report saved.".into())
                                        .unwrap_or_else(|e| e);
                                }
                            }
                        }
                        ui.checkbox(
                            &mut self.confirm,
                            "I confirm source delimiter and remaining values",
                        );
                        if ui
                            .add_enabled(
                                self.confirm
                                    && self
                                        .plan
                                        .as_ref()
                                        .is_some_and(|p| p.report["plan_ready"] == true),
                                egui::Button::new("Export masked copy…"),
                            )
                            .clicked()
                        {
                            if let (Some(path), Some(plan), Some(dest)) = (
                                self.path.clone(),
                                self.plan.clone(),
                                rfd::FileDialog::new()
                                    .set_file_name("masked.csv")
                                    .save_file(),
                            ) {
                                let (tx, c) = self.worker();
                                thread::spawn(move || {
                                    let _ = tx.send(Done::Export(export(
                                        &path,
                                        &dest,
                                        &plan.options,
                                        plan.policy.as_ref().unwrap(),
                                        Some(&plan),
                                        Some(&c),
                                    )));
                                });
                            }
                        }
                    });
                });
                if self.work.is_some() && ui.button("Cancel").clicked() {
                    if let Some(c) = &self.cancel {
                        c.store(true, Ordering::Relaxed);
                    }
                }
                egui::ScrollArea::vertical()
                    .max_height((ui.available_height() - 32.).max(60.))
                    .show(ui, |ui| {
                        if let Some(s) = self.plan.as_ref().or(self.inspection.as_ref()) {
                            ui.monospace(
                                serde_json::to_string_pretty(&s.report).unwrap_or_default(),
                            );
                        }
                    });
                ui.label(&self.status);
            });
        }
    }
    pub fn run() -> Result<()> {
        eframe::run_native(
            "DataMasker",
            eframe::NativeOptions {
                viewport: egui::ViewportBuilder::default().with_inner_size([1000., 740.]),
                ..Default::default()
            },
            Box::new(|cc| {
                cc.egui_ctx.set_visuals(egui::Visuals::dark());
                Ok(Box::<App>::default())
            }),
        )
        .map_err(|e| e.to_string())
    }
}
