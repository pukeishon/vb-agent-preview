//! Bounded, panic-safe, killable pure-Rust PDF text extraction (REV1 §2.1 &
//! Owner Implementation Constraint #1).
//!
//! Why a separately killable worker process (`vb-agent __internal-pdf-worker`)?
//! `pdf-extract` / `lopdf` parsing is synchronous CPU-bound Rust code with no
//! internal cancellation callback inside deep CMap/font/PostScript loops. A
//! `tokio::time::timeout` around `spawn_blocking` only stops waiting; the thread
//! keeps consuming CPU and RAM. Running extraction in a dedicated OS worker
//! assigned to a Windows Job Object (`KILL_ON_JOB_CLOSE | PROCESS_MEMORY`) or
//! Unix process group (`setpgid` + `RLIMIT_AS`) ensures timeout and cancellation
//! genuinely terminate the worker PID and any descendants, with OS settlement
//! verified before returning.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::process::{run_argv_bounded, ExecutionOutcome};
use crate::types::CancellationToken;
use crate::web::extract::{ExtractedDocument, ExtractionStatus};
use crate::web::policy::{
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_PDF_MAX_DECODED_STREAM_BYTES, DEFAULT_PDF_MAX_OBJECTS,
    DEFAULT_PDF_MAX_OBJECT_STREAMS, DEFAULT_PDF_MAX_PAGES, DEFAULT_PDF_TIMEOUT_MS,
};

/// Hard worker OS virtual/process memory cap (256 MiB) enforced via Windows
/// `JOB_OBJECT_LIMIT_PROCESS_MEMORY` / Unix `RLIMIT_AS`.
pub const WORKER_MEMORY_LIMIT_BYTES: usize = 256 * 1024 * 1024;
/// Hard cap on extracted UTF-8 text returned by the worker (2 MiB).
pub const MAX_PDF_TEXT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum chained `/Filter` stages permitted on any PDF stream (blocks nested
/// multi-layer FlateDecode decompression bombs before `lopdf` parses them).
pub const MAX_STREAM_FILTER_CHAIN: usize = 2;

static WORKER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct PdfLimits {
    pub max_input_bytes: usize,
    pub max_pages: usize,
    pub max_objects: usize,
    pub max_object_streams: usize,
    pub max_decoded_stream_bytes: usize,
    pub max_output_bytes: usize,
    pub timeout: Duration,
    pub worker_memory_limit_bytes: usize,
}

impl Default for PdfLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_pages: DEFAULT_PDF_MAX_PAGES,
            max_objects: DEFAULT_PDF_MAX_OBJECTS,
            max_object_streams: DEFAULT_PDF_MAX_OBJECT_STREAMS,
            max_decoded_stream_bytes: DEFAULT_PDF_MAX_DECODED_STREAM_BYTES,
            max_output_bytes: MAX_PDF_TEXT_BYTES,
            timeout: Duration::from_millis(DEFAULT_PDF_TIMEOUT_MS),
            worker_memory_limit_bytes: WORKER_MEMORY_LIMIT_BYTES,
        }
    }
}

/// Optional worker invocation override (used in offline tests to witness real
/// OS process/Job termination on cancellation/timeout without live flakiness).
#[derive(Clone, Default)]
pub struct PdfWorkerSpec {
    /// Explicit path to `vb-agent` binary (defaults to `resolve_worker_exe()`).
    pub worker_exe: Option<PathBuf>,
    /// Optional custom argv replacing the default worker command (test-only hook
    /// for deterministic cancellation/timeout PID-kill witnesses).
    pub custom_argv: Option<Vec<String>>,
    /// Optional callback invoked with the live worker PID immediately after spawn.
    pub on_spawn: Option<Arc<dyn Fn(u32) + Send + Sync>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfOutcomeKind {
    Ok,
    NoTextLayer,
    Encrypted,
    Malformed,
    LimitExceeded,
    TimedOut,
    Cancelled,
    WorkerFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfWorkerReport {
    pub kind: PdfOutcomeKind,
    pub title: Option<String>,
    pub text: String,
    pub pages_total: usize,
    pub pages_extracted: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PdfExtractionOutcome {
    pub report: PdfWorkerReport,
    /// Live OS PID of the spawned worker subprocess (if spawned).
    pub worker_pid: Option<u32>,
    /// True when the host actively terminated the worker via Job Object / `-pgid`.
    pub terminated_by_host: bool,
}

impl PdfExtractionOutcome {
    pub fn into_extracted_document(self) -> ExtractedDocument {
        match self.report.kind {
            PdfOutcomeKind::Ok => ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::Ok,
                title: self.report.title,
                content: self.report.text,
                error: None,
            },
            PdfOutcomeKind::NoTextLayer => ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::NoTextLayer,
                title: self.report.title,
                content: "[PDF: no extractable text layer — scanned/image-only document; configure an OCR extract backend if needed]".to_string(),
                error: None,
            },
            PdfOutcomeKind::Encrypted => ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::Error,
                title: None,
                content: String::new(),
                error: Some(
                    self.report
                        .error
                        .unwrap_or_else(|| "pdf_encrypted: encrypted or password-protected PDF".into()),
                ),
            },
            PdfOutcomeKind::Malformed => ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::Error,
                title: None,
                content: String::new(),
                error: Some(
                    self.report
                        .error
                        .unwrap_or_else(|| "pdf_malformed: invalid or corrupted PDF structure".into()),
                ),
            },
            PdfOutcomeKind::LimitExceeded => ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::Error,
                title: None,
                content: String::new(),
                error: Some(
                    self.report
                        .error
                        .unwrap_or_else(|| "pdf_limit_exceeded: PDF exceeded resource bounds".into()),
                ),
            },
            PdfOutcomeKind::TimedOut => ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::Error,
                title: None,
                content: String::new(),
                error: Some(
                    self.report
                        .error
                        .unwrap_or_else(|| "pdf_timeout: PDF worker exceeded deadline and was terminated".into()),
                ),
            },
            PdfOutcomeKind::Cancelled => ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::Error,
                title: None,
                content: String::new(),
                error: Some("pdf_cancelled: PDF worker cancelled and terminated".into()),
            },
            PdfOutcomeKind::WorkerFailed => ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::Error,
                title: None,
                content: String::new(),
                error: Some(
                    self.report
                        .error
                        .unwrap_or_else(|| "pdf_worker_failed: PDF worker exited unexpectedly".into()),
                ),
            },
        }
    }
}

/// Fast pre-parse raw byte structural check executed BEFORE spawning or calling
/// `lopdf::Document::load_mem`. Stops oversized inputs, non-PDF bytes, chained
/// decompression-filter bombs, and extreme object / ObjStm counts in O(n) time.
pub fn precheck_pdf_bytes(bytes: &[u8], limits: &PdfLimits) -> Result<(), PdfWorkerReport> {
    if bytes.len() > limits.max_input_bytes {
        return Err(PdfWorkerReport {
            kind: PdfOutcomeKind::LimitExceeded,
            title: None,
            text: String::new(),
            pages_total: 0,
            pages_extracted: 0,
            error: Some(format!(
                "pdf_limit_exceeded: input size {} bytes exceeds limit {} bytes",
                bytes.len(),
                limits.max_input_bytes
            )),
        });
    }
    let head = &bytes[..bytes.len().min(1024)];
    if !head.windows(5).any(|w| w == b"%PDF-") {
        return Err(PdfWorkerReport {
            kind: PdfOutcomeKind::Malformed,
            title: None,
            text: String::new(),
            pages_total: 0,
            pages_extracted: 0,
            error: Some("pdf_malformed: missing %PDF- header".into()),
        });
    }

    // 1. Count raw indirect objects (`<digits> <digits> obj`).
    let mut obj_count = 0usize;
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if &bytes[i..i + 3] == b"obj"
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
            && (i + 3 == bytes.len() || is_pdf_delim_or_ws(bytes[i + 3]))
        {
            obj_count += 1;
            if obj_count > limits.max_objects {
                return Err(PdfWorkerReport {
                    kind: PdfOutcomeKind::LimitExceeded,
                    title: None,
                    text: String::new(),
                    pages_total: 0,
                    pages_extracted: 0,
                    error: Some(format!(
                        "pdf_limit_exceeded: raw PDF object count exceeded limit {}",
                        limits.max_objects
                    )),
                });
            }
            i += 3;
            continue;
        }
        i += 1;
    }

    // 2. Count `/ObjStm` object streams & check declared `/N` counts.
    let mut objstm_count = 0usize;
    let mut total_objstm_n = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = find_bytes(&bytes[pos..], b"/ObjStm") {
        let abs = pos + rel;
        objstm_count += 1;
        if objstm_count > limits.max_object_streams {
            return Err(PdfWorkerReport {
                kind: PdfOutcomeKind::LimitExceeded,
                title: None,
                text: String::new(),
                pages_total: 0,
                pages_extracted: 0,
                error: Some(format!(
                    "pdf_limit_exceeded: /ObjStm count exceeded limit {}",
                    limits.max_object_streams
                )),
            });
        }
        // Inspect surrounding dictionary window for `/N <count>`
        let win_start = abs.saturating_sub(256);
        let win_end = (abs + 256).min(bytes.len());
        if let Some(n_val) = parse_pdf_dict_uint(&bytes[win_start..win_end], b"/N") {
            total_objstm_n = total_objstm_n.saturating_add(n_val);
            if total_objstm_n > limits.max_objects {
                return Err(PdfWorkerReport {
                    kind: PdfOutcomeKind::LimitExceeded,
                    title: None,
                    text: String::new(),
                    pages_total: 0,
                    pages_extracted: 0,
                    error: Some(format!(
                        "pdf_limit_exceeded: /ObjStm declared /N={} exceeds max_objects={}",
                        total_objstm_n, limits.max_objects
                    )),
                });
            }
        }
        pos = abs + 7;
    }

    // 3. Reject chained `/Filter [...]` decompression bombs (> MAX_STREAM_FILTER_CHAIN)
    //    and declared `/DL <bytes>` exceeding `max_decoded_stream_bytes`.
    let mut fpos = 0usize;
    while let Some(rel) = find_bytes(&bytes[fpos..], b"/Filter") {
        let abs = fpos + rel + 7;
        let rest = &bytes[abs..bytes.len().min(abs + 512)];
        let trimmed = skip_ws(rest);
        if trimmed.starts_with(b"[") {
            if let Some(close) = trimmed.iter().position(|&b| b == b']') {
                let inside = &trimmed[1..close];
                let filter_count = inside.iter().filter(|&&b| b == b'/').count();
                if filter_count > MAX_STREAM_FILTER_CHAIN {
                    return Err(PdfWorkerReport {
                        kind: PdfOutcomeKind::LimitExceeded,
                        title: None,
                        text: String::new(),
                        pages_total: 0,
                        pages_extracted: 0,
                        error: Some(format!(
                            "pdf_limit_exceeded: chained /Filter array has {} stages (max {})",
                            filter_count, MAX_STREAM_FILTER_CHAIN
                        )),
                    });
                }
            }
        }
        fpos = abs;
    }

    let mut dpos = 0usize;
    let mut total_dl = 0usize;
    while let Some(rel) = find_bytes(&bytes[dpos..], b"/DL") {
        let abs = dpos + rel;
        if let Some(dl) = parse_pdf_dict_uint(&bytes[abs..bytes.len().min(abs + 64)], b"/DL") {
            total_dl = total_dl.saturating_add(dl);
            if total_dl > limits.max_decoded_stream_bytes {
                return Err(PdfWorkerReport {
                    kind: PdfOutcomeKind::LimitExceeded,
                    title: None,
                    text: String::new(),
                    pages_total: 0,
                    pages_extracted: 0,
                    error: Some(format!(
                        "pdf_limit_exceeded: declared decoded stream length {} exceeds limit {}",
                        total_dl, limits.max_decoded_stream_bytes
                    )),
                });
            }
        }
        dpos = abs + 3;
    }

    Ok(())
}

/// Host entry point: validates pre-parse bounds, then spawns the separately
/// killable `vb-agent __internal-pdf-worker` OS process inside a Windows Job
/// Object / Unix process group bound to `limits.timeout` and `cancel`.
pub fn extract_pdf_isolated(
    bytes: &[u8],
    limits: &PdfLimits,
    cancel: &CancellationToken,
    worker_spec: Option<&PdfWorkerSpec>,
) -> PdfExtractionOutcome {
    if cancel.is_cancelled() {
        return PdfExtractionOutcome {
            report: PdfWorkerReport {
                kind: PdfOutcomeKind::Cancelled,
                title: None,
                text: String::new(),
                pages_total: 0,
                pages_extracted: 0,
                error: Some("pdf_cancelled: cancelled before worker spawn".into()),
            },
            worker_pid: None,
            terminated_by_host: false,
        };
    }

    let has_custom_argv = worker_spec.and_then(|s| s.custom_argv.as_ref()).is_some();
    if !has_custom_argv {
        if let Err(report) = precheck_pdf_bytes(bytes, limits) {
            return PdfExtractionOutcome {
                report,
                worker_pid: None,
                terminated_by_host: false,
            };
        }
    }

    // Create private temp input/output files (outside any Git worktree) and
    // clean them up unconditionally on Drop.
    let tmp_dir = std::env::temp_dir();
    let seq = WORKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let in_path = tmp_dir.join(format!("vbag-pdf-in-{}-{}.pdf", pid, seq));
    let out_path = tmp_dir.join(format!("vbag-pdf-out-{}-{}.json", pid, seq));
    struct TmpCleanup(PathBuf, PathBuf);
    impl Drop for TmpCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
            let _ = fs::remove_file(&self.1);
        }
    }
    let _cleanup = TmpCleanup(in_path.clone(), out_path.clone());

    if let Err(e) = fs::write(&in_path, bytes) {
        return PdfExtractionOutcome {
            report: PdfWorkerReport {
                kind: PdfOutcomeKind::WorkerFailed,
                title: None,
                text: String::new(),
                pages_total: 0,
                pages_extracted: 0,
                error: Some(format!("pdf_worker_failed: could not stage temp PDF: {}", e)),
            },
            worker_pid: None,
            terminated_by_host: false,
        };
    }

    let argv = if let Some(custom) = worker_spec.and_then(|s| s.custom_argv.clone()) {
        custom
    } else {
        let exe = match worker_spec
            .and_then(|s| s.worker_exe.clone())
            .or_else(resolve_worker_exe)
        {
            Some(p) => p,
            None => {
                return PdfExtractionOutcome {
                    report: PdfWorkerReport {
                        kind: PdfOutcomeKind::WorkerFailed,
                        title: None,
                        text: String::new(),
                        pages_total: 0,
                        pages_extracted: 0,
                        error: Some(
                            "pdf_worker_failed: unable to locate vb-agent worker executable".into(),
                        ),
                    },
                    worker_pid: None,
                    terminated_by_host: false,
                };
            }
        };
        vec![
            exe.to_string_lossy().into_owned(),
            "__internal-pdf-worker".to_string(),
            "--input".to_string(),
            in_path.to_string_lossy().into_owned(),
            "--output".to_string(),
            out_path.to_string_lossy().into_owned(),
            "--max-input-bytes".to_string(),
            limits.max_input_bytes.to_string(),
            "--max-pages".to_string(),
            limits.max_pages.to_string(),
            "--max-objects".to_string(),
            limits.max_objects.to_string(),
            "--max-decoded-bytes".to_string(),
            limits.max_decoded_stream_bytes.to_string(),
            "--max-output-bytes".to_string(),
            limits.max_output_bytes.to_string(),
            "--timeout-ms".to_string(),
            limits.timeout.as_millis().max(1).to_string(),
        ]
    };

    // Strip all secrets from the PDF worker environment (AP-1 R3.3).
    let worker_env: Vec<(String, String)> = minimal_worker_env();
    let observed_pid = Arc::new(AtomicU32::new(0));
    let observed_pid_cb = Arc::clone(&observed_pid);
    let user_cb = worker_spec.and_then(|s| s.on_spawn.clone());
    let on_spawn = move |child_pid: u32| {
        observed_pid_cb.store(child_pid, Ordering::SeqCst);
        if let Some(ref cb) = user_cb {
            cb(child_pid);
        }
    };

    let out = run_argv_bounded(
        &argv,
        &tmp_dir,
        &worker_env,
        limits.timeout,
        cancel,
        64 * 1024,
        Some(limits.worker_memory_limit_bytes),
        Some(&on_spawn),
    );
    let worker_pid = match observed_pid.load(Ordering::SeqCst) {
        0 => None,
        p => Some(p),
    };

    match out.outcome {
        ExecutionOutcome::Cancelled => PdfExtractionOutcome {
            report: PdfWorkerReport {
                kind: PdfOutcomeKind::Cancelled,
                title: None,
                text: String::new(),
                pages_total: 0,
                pages_extracted: 0,
                error: Some("pdf_cancelled: PDF worker terminated on request cancellation".into()),
            },
            worker_pid,
            terminated_by_host: true,
        },
        ExecutionOutcome::TimedOut => PdfExtractionOutcome {
            report: PdfWorkerReport {
                kind: PdfOutcomeKind::TimedOut,
                title: None,
                text: String::new(),
                pages_total: 0,
                pages_extracted: 0,
                error: Some(format!(
                    "pdf_timeout: PDF worker exceeded {} ms deadline and was terminated",
                    limits.timeout.as_millis()
                )),
            },
            worker_pid,
            terminated_by_host: true,
        },
        ExecutionOutcome::SettlementUnknown => PdfExtractionOutcome {
            report: PdfWorkerReport {
                kind: PdfOutcomeKind::WorkerFailed,
                title: None,
                text: String::new(),
                pages_total: 0,
                pages_extracted: 0,
                error: Some(
                    "pdf_worker_failed: worker process termination settlement could not be confirmed"
                        .into(),
                ),
            },
            worker_pid,
            terminated_by_host: true,
        },
        ExecutionOutcome::Normal => match fs::read_to_string(&out_path) {
            Ok(raw_json) => match serde_json::from_str::<PdfWorkerReport>(&raw_json) {
                Ok(report) => PdfExtractionOutcome {
                    report,
                    worker_pid,
                    terminated_by_host: false,
                },
                Err(e) => PdfExtractionOutcome {
                    report: PdfWorkerReport {
                        kind: PdfOutcomeKind::WorkerFailed,
                        title: None,
                        text: String::new(),
                        pages_total: 0,
                        pages_extracted: 0,
                        error: Some(format!("pdf_worker_failed: malformed worker report: {}", e)),
                    },
                    worker_pid,
                    terminated_by_host: false,
                },
            },
            Err(_) => {
                // Non-zero exit (for example, OS memory-limit OOM abort inside
                // the Job Object on an extreme FlateDecode bomb) is surfaced as
                // a typed resource limit / worker error without harming the host.
                let stderr_trim = out.stderr.trim();
                let kind = if stderr_trim.contains("memory allocation")
                    || out.exit_code == -1073741819
                    || out.exit_code == -1073740791
                    || out.exit_code == 137
                {
                    PdfOutcomeKind::LimitExceeded
                } else {
                    PdfOutcomeKind::Malformed
                };
                PdfExtractionOutcome {
                    report: PdfWorkerReport {
                        kind,
                        title: None,
                        text: String::new(),
                        pages_total: 0,
                        pages_extracted: 0,
                        error: Some(format!(
                            "pdf_worker_aborted: exit_code={} {}",
                            out.exit_code,
                            if stderr_trim.is_empty() {
                                "(no stderr)"
                            } else {
                                stderr_trim
                            }
                        )),
                    },
                    worker_pid,
                    terminated_by_host: false,
                }
            }
        },
        ExecutionOutcome::Abnormal | ExecutionOutcome::SpawnFailed | ExecutionOutcome::EmptyArgv => {
            PdfExtractionOutcome {
                report: PdfWorkerReport {
                    kind: PdfOutcomeKind::WorkerFailed,
                    title: None,
                    text: String::new(),
                    pages_total: 0,
                    pages_extracted: 0,
                    error: Some(format!(
                        "pdf_worker_failed: {:?} {}",
                        out.outcome,
                        out.stderr.trim()
                    )),
                },
                worker_pid,
                terminated_by_host: false,
            }
        }
    }
}

/// Locate the `vb-agent` binary both in production (`current_exe`) and when
/// invoked from unit/integration tests under `target/<profile>/deps/`.
pub fn resolve_worker_exe() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("CARGO_BIN_EXE_vb-agent") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let bin_name = if cfg!(windows) {
        "vb-agent.exe"
    } else {
        "vb-agent"
    };
    if exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(bin_name))
    {
        return Some(exe);
    }
    // Under `cargo test`, unit test binaries live in `<target>/<profile>/deps/`;
    // the compiled `vb-agent` binary lives one directory up in `<target>/<profile>/`.
    if let Some(parent) = exe.parent() {
        let direct = parent.join(bin_name);
        if direct.is_file() {
            return Some(direct);
        }
        if let Some(grand) = parent.parent() {
            let sibling = grand.join(bin_name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    None
}

fn minimal_worker_env() -> Vec<(String, String)> {
    let mut env = Vec::new();
    for key in ["SystemRoot", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH"] {
        if let Ok(val) = std::env::var(key) {
            env.push((key.to_string(), val));
        }
    }
    env
}

/// Entry point executed inside the isolated `vb-agent __internal-pdf-worker` subprocess.
pub fn run_worker_cli(args: &[String]) -> i32 {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut limits = PdfLimits::default();
    let mut i = 0usize;
    while i < args.len() {
        let key = args[i].as_str();
        let val = args.get(i + 1).map(String::as_str);
        match (key, val) {
            ("--input", Some(v)) => {
                input = Some(PathBuf::from(v));
                i += 2;
            }
            ("--output", Some(v)) => {
                output = Some(PathBuf::from(v));
                i += 2;
            }
            ("--max-input-bytes", Some(v)) => {
                if let Ok(n) = v.parse() {
                    limits.max_input_bytes = n;
                }
                i += 2;
            }
            ("--max-pages", Some(v)) => {
                if let Ok(n) = v.parse() {
                    limits.max_pages = n;
                }
                i += 2;
            }
            ("--max-objects", Some(v)) => {
                if let Ok(n) = v.parse() {
                    limits.max_objects = n;
                }
                i += 2;
            }
            ("--max-decoded-bytes", Some(v)) => {
                if let Ok(n) = v.parse() {
                    limits.max_decoded_stream_bytes = n;
                }
                i += 2;
            }
            ("--max-output-bytes", Some(v)) => {
                if let Ok(n) = v.parse() {
                    limits.max_output_bytes = n;
                }
                i += 2;
            }
            ("--timeout-ms", Some(v)) => {
                if let Ok(n) = v.parse() {
                    limits.timeout = Duration::from_millis(n);
                }
                i += 2;
            }
            _ => {
                eprintln!("invalid internal pdf worker argument: {}", key);
                return 2;
            }
        }
    }
    let (Some(in_path), Some(out_path)) = (input, output) else {
        eprintln!("missing --input or --output for internal pdf worker");
        return 2;
    };
    let report = match fs::read(&in_path) {
        Ok(bytes) => extract_pdf_in_worker(&bytes, &limits),
        Err(e) => PdfWorkerReport {
            kind: PdfOutcomeKind::WorkerFailed,
            title: None,
            text: String::new(),
            pages_total: 0,
            pages_extracted: 0,
            error: Some(format!("failed to read input PDF: {}", e)),
        },
    };
    let json = serde_json::to_string(&report).unwrap_or_else(|_| {
        "{\"kind\":\"worker_failed\",\"title\":null,\"text\":\"\",\"pages_total\":0,\"pages_extracted\":0,\"error\":\"serialize failed\"}".to_string()
    });
    if let Err(e) = fs::write(&out_path, json) {
        eprintln!("failed to write pdf worker output: {}", e);
        return 1;
    }
    0
}

/// Core panic-safe, bounded, page-checkpointed PDF extraction executed inside
/// the isolated worker process.
pub fn extract_pdf_in_worker(bytes: &[u8], limits: &PdfLimits) -> PdfWorkerReport {
    let deadline = Instant::now() + limits.timeout;
    if let Err(report) = precheck_pdf_bytes(bytes, limits) {
        return report;
    }

    // 1. Parse PDF document with panic guard.
    let doc = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        pdf_extract::Document::load_mem(bytes)
    })) {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            let msg = e.to_string();
            let kind = if msg.to_ascii_lowercase().contains("decrypt")
                || msg.to_ascii_lowercase().contains("encrypt")
            {
                PdfOutcomeKind::Encrypted
            } else {
                PdfOutcomeKind::Malformed
            };
            return PdfWorkerReport {
                kind,
                title: None,
                text: String::new(),
                pages_total: 0,
                pages_extracted: 0,
                error: Some(format!("pdf_malformed: {}", msg)),
            };
        }
        Err(_) => {
            return PdfWorkerReport {
                kind: PdfOutcomeKind::Malformed,
                title: None,
                text: String::new(),
                pages_total: 0,
                pages_extracted: 0,
                error: Some("pdf_malformed: parser panicked on malformed PDF".into()),
            };
        }
    };

    // 2. Reject encrypted / password-protected PDFs cleanly.
    if doc.is_encrypted() {
        return PdfWorkerReport {
            kind: PdfOutcomeKind::Encrypted,
            title: None,
            text: String::new(),
            pages_total: 0,
            pages_extracted: 0,
            error: Some("pdf_encrypted: encrypted or password-protected PDF is not supported".into()),
        };
    }

    // 3. Post-parse structural bounds (objects, pages, cumulative decoded stream bytes).
    if doc.objects.len() > limits.max_objects {
        return PdfWorkerReport {
            kind: PdfOutcomeKind::LimitExceeded,
            title: None,
            text: String::new(),
            pages_total: 0,
            pages_extracted: 0,
            error: Some(format!(
                "pdf_limit_exceeded: parsed object count {} exceeds limit {}",
                doc.objects.len(),
                limits.max_objects
            )),
        };
    }

    let pages = doc.get_pages();
    let pages_total = pages.len();
    if pages_total > limits.max_pages {
        return PdfWorkerReport {
            kind: PdfOutcomeKind::LimitExceeded,
            title: None,
            text: String::new(),
            pages_total,
            pages_extracted: 0,
            error: Some(format!(
                "pdf_limit_exceeded: page count {} exceeds limit {}",
                pages_total, limits.max_pages
            )),
        };
    }

    // Verify cumulative decoded stream sizes before invoking `pdf_extract`
    // (checking both raw stream length and Flate/LZW decoded size per stream,
    // checkpointing deadline between streams).
    let mut cumulative_decoded: usize = 0;
    for obj in doc.objects.values() {
        if Instant::now() >= deadline {
            return PdfWorkerReport {
                kind: PdfOutcomeKind::TimedOut,
                title: None,
                text: String::new(),
                pages_total,
                pages_extracted: 0,
                error: Some("pdf_timeout: exceeded deadline during stream inspection".into()),
            };
        }
        if let pdf_extract::Object::Stream(ref stream) = obj {
            // Check filter chain length on parsed dict as well.
            if let Ok(filters) = stream.filters() {
                if filters.len() > MAX_STREAM_FILTER_CHAIN {
                    return PdfWorkerReport {
                        kind: PdfOutcomeKind::LimitExceeded,
                        title: None,
                        text: String::new(),
                        pages_total,
                        pages_extracted: 0,
                        error: Some(format!(
                            "pdf_limit_exceeded: stream filter chain length {} exceeds max {}",
                            filters.len(),
                            MAX_STREAM_FILTER_CHAIN
                        )),
                    };
                }
            }
            let stream_bytes = if stream.is_compressed() {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    stream.decompressed_content()
                })) {
                    Ok(Ok(dec)) => dec.len(),
                    Ok(Err(_)) => stream.content.len(),
                    Err(_) => {
                        return PdfWorkerReport {
                            kind: PdfOutcomeKind::Malformed,
                            title: None,
                            text: String::new(),
                            pages_total,
                            pages_extracted: 0,
                            error: Some(
                                "pdf_malformed: stream decompression panicked on malformed PDF"
                                    .into(),
                            ),
                        };
                    }
                }
            } else {
                stream.content.len()
            };
            cumulative_decoded = cumulative_decoded.saturating_add(stream_bytes);
            if cumulative_decoded > limits.max_decoded_stream_bytes {
                return PdfWorkerReport {
                    kind: PdfOutcomeKind::LimitExceeded,
                    title: None,
                    text: String::new(),
                    pages_total,
                    pages_extracted: 0,
                    error: Some(format!(
                        "pdf_limit_exceeded: decoded stream bytes {} exceeded cap {}",
                        cumulative_decoded, limits.max_decoded_stream_bytes
                    )),
                };
            }
        }
    }

    let title = extract_pdf_title(&doc);
    if pages_total == 0 {
        return PdfWorkerReport {
            kind: PdfOutcomeKind::NoTextLayer,
            title,
            text: String::new(),
            pages_total: 0,
            pages_extracted: 0,
            error: None,
        };
    }

    // 4. Page-by-page checkpointed extraction with panic guard + output byte cap
    //    + cooperative deadline check between every page.
    let mut combined = String::new();
    let mut pages_extracted = 0usize;
    let mut page_nums: Vec<u32> = pages.keys().copied().collect();
    page_nums.sort_unstable();

    for page_num in page_nums {
        if Instant::now() >= deadline {
            return PdfWorkerReport {
                kind: PdfOutcomeKind::TimedOut,
                title,
                text: String::new(),
                pages_total,
                pages_extracted,
                error: Some("pdf_timeout: exceeded deadline during page extraction".into()),
            };
        }
        let page_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut page_text = String::new();
            let mut output = pdf_extract::PlainTextOutput::new(&mut page_text);
            pdf_extract::output_doc_page(&doc, &mut output, page_num).map(|()| page_text)
        }));
        match page_res {
            Ok(Ok(page_text)) => {
                pages_extracted += 1;
                let trimmed = page_text.trim();
                if !trimmed.is_empty() {
                    if !combined.is_empty() {
                        combined.push_str("\n\n");
                    }
                    if pages_total > 1 {
                        combined.push_str(&format!("--- Page {} ---\n", page_num));
                    }
                    let remaining = limits.max_output_bytes.saturating_sub(combined.len());
                    if remaining == 0 {
                        break;
                    }
                    if trimmed.len() <= remaining {
                        combined.push_str(trimmed);
                    } else {
                        let mut end = remaining;
                        while end > 0 && !trimmed.is_char_boundary(end) {
                            end -= 1;
                        }
                        combined.push_str(&trimmed[..end]);
                        break;
                    }
                }
            }
            Ok(Err(e)) => {
                return PdfWorkerReport {
                    kind: PdfOutcomeKind::Malformed,
                    title,
                    text: String::new(),
                    pages_total,
                    pages_extracted,
                    error: Some(format!("pdf_malformed: page {} failed: {}", page_num, e)),
                };
            }
            Err(_) => {
                return PdfWorkerReport {
                    kind: PdfOutcomeKind::Malformed,
                    title,
                    text: String::new(),
                    pages_total,
                    pages_extracted,
                    error: Some(format!(
                        "pdf_malformed: parser panicked extracting page {}",
                        page_num
                    )),
                };
            }
        }
    }

    // Check whether any printable non-whitespace text exists; scanned/image-only
    // PDFs produce a clean typed `NoTextLayer` result.
    let has_text = combined
        .chars()
        .any(|c| !c.is_whitespace() && !c.is_control());
    if !has_text {
        return PdfWorkerReport {
            kind: PdfOutcomeKind::NoTextLayer,
            title,
            text: String::new(),
            pages_total,
            pages_extracted,
            error: None,
        };
    }

    PdfWorkerReport {
        kind: PdfOutcomeKind::Ok,
        title,
        text: combined,
        pages_total,
        pages_extracted,
        error: None,
    }
}

fn extract_pdf_title(doc: &pdf_extract::Document) -> Option<String> {
    let info_id = doc.trailer.get(b"Info").ok()?.as_reference().ok()?;
    let info = doc.get_object(info_id).ok()?.as_dict().ok()?;
    let title_obj = info.get(b"Title").ok()?;
    if let pdf_extract::Object::String(bytes, _) = title_obj {
        let s = String::from_utf8_lossy(bytes).trim().to_string();
        if !s.is_empty() && !s.chars().any(|c| c == '\0') {
            return Some(s);
        }
    }
    None
}

fn is_pdf_delim_or_ws(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn skip_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

fn parse_pdf_dict_uint(window: &[u8], key: &[u8]) -> Option<usize> {
    let pos = find_bytes(window, key)?;
    let after_key = &window[pos + key.len()..];
    // Require whitespace or delimiter immediately after key so `/N` doesn't match `/Name`.
    if after_key.first().is_none_or(|b| !b.is_ascii_whitespace()) {
        return None;
    }
    let digits_start = skip_ws(after_key);
    let len = digits_start
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if len == 0 {
        return None;
    }
    std::str::from_utf8(&digits_start[..len]).ok()?.parse().ok()
}

/// Ensure the `Path` helper stays unused-warning-free on all targets.
#[allow(dead_code)]
fn _path_check(_p: &Path) {}
