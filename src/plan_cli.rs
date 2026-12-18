//! CLI adapter for Plan Mode. Review and export never construct a provider.
use std::{collections::BTreeMap, io::Read, path::Path};
use vb_agent::planning::{Decision, Depth, PlanOutcome, MAX_METHODOLOGY_BYTES};
use vb_agent::provider::OpenAiCompatProvider;
use vb_agent::runtime::{default_generated_roots, ContextPolicy, EngineConfig, Runtime};
use vb_agent::session::SessionStore;
use vb_agent::types::CancellationToken;
use vb_agent::ModelProvider;

const USAGE: &str = "vb-agent plan draft --worktree <dir> --session-dir <dir> --goal <text> --provider openai [--resume <id>]\n\
    Add --depth normal|super or --superplan-skill <file> to plan draft.\n\
    vb-agent /superplan <draft options>  (alias for plan draft --depth super)\n\
    vb-agent plan <show|export> --worktree <dir> --session-dir <dir> <id>\n\
    vb-agent plan <approve|withdraw> --worktree <dir> --session-dir <dir> <id>@<rev> <sha256>\n\
    vb-agent plan request-changes --worktree <dir> --session-dir <dir> <id>@<rev> <sha256> <feedback>";

pub(super) fn run(args: &[String], shortcut: bool) -> Result<String, String> {
    if matches!(args, [arg] if arg == "--help") {
        return Ok(USAGE.into());
    }
    // PC-6a C1: Planning has a separate dispatch and must reject a strategy
    // policy at startup rather than silently applying or ignoring it.
    if args
        .iter()
        .any(|a| a == "--strategy-policy" || a.starts_with("--strategy-policy="))
    {
        return Err("strategy policy (--strategy-policy) is not supported in planning mode".into());
    }
    if std::env::var_os("VB_STRATEGY_POLICY")
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        return Err(
            "strategy policy (VB_STRATEGY_POLICY) is not supported in planning mode".into(),
        );
    }
    let (verb, rest) = if shortcut {
        ("draft", args)
    } else {
        let (verb, rest) = args.split_first().ok_or(USAGE)?;
        (verb.as_str(), rest)
    };
    let (draft, argc, decision) = match verb {
        "draft" => (true, 0, None),
        "show" | "export" => (false, 1, None),
        "approve" => (false, 2, Some(Decision::Approve)),
        "withdraw" => (false, 2, Some(Decision::Withdraw)),
        "request-changes" => (false, 3, Some(Decision::RequestChanges)),
        _ => return Err(USAGE.into()),
    };
    let mut opts = BTreeMap::new();
    let mut positional = Vec::new();
    let mut iter = rest.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') {
            positional.push(arg);
            continue;
        }
        if !matches!(arg, "--worktree" | "--session-dir")
            && !(draft
                && matches!(
                    arg,
                    "--goal" | "--provider" | "--resume" | "--depth" | "--superplan-skill"
                ))
        {
            return Err(format!("{arg} is not allowed in plan {verb}"));
        }
        let value = iter
            .next()
            .filter(|s| !s.starts_with("--") && !s.trim().is_empty())
            .ok_or_else(|| format!("{arg} requires a value"))?;
        if opts.insert(arg, value).is_some() {
            return Err(format!("duplicate {arg}"));
        }
    }
    if positional.len() != argc {
        return Err(USAGE.into());
    }
    let worktree = Path::new(opts.get("--worktree").ok_or("--worktree is required")?);
    let dir = Path::new(
        opts.get("--session-dir")
            .ok_or("--session-dir is required")?,
    );
    let reopen =
        |id: &str| SessionStore::open_for_resume(dir, id, worktree).map_err(|e| e.to_string());
    if draft {
        if opts.get("--provider") != Some(&"openai") {
            return Err(
                "plan draft requires explicit --provider openai; no default or fallback".into(),
            );
        }
        let goal = opts.get("--goal").ok_or("--goal is required")?;
        if goal.len() > 4096
            || vb_agent::policy::contains_credential(goal, &["OPENAI_API_KEY".into()])
        {
            return Err("invalid planning objective".into());
        }
        let selected = match opts.get("--depth").copied() {
            Some("normal") if shortcut => return Err("/superplan requires super depth".into()),
            Some("normal") => Some(Depth::Normal),
            Some("super") => Some(Depth::Super),
            Some(_) => return Err("--depth must be normal or super".into()),
            None if shortcut => Some(Depth::Super),
            None => None,
        };
        let mut resumed = opts.get("--resume").map(|id| reopen(id)).transpose()?;
        let depth = if let Some(store) = &resumed {
            let depth = store.planning_depth().ok_or("not a planning session")?;
            if selected.is_some_and(|d| d != depth) {
                return Err("requested depth does not match the planning session".into());
            }
            depth
        } else {
            selected.unwrap_or_default()
        };
        let skill = opts.get("--superplan-skill");
        if skill.is_some() && depth != Depth::Super {
            return Err("--superplan-skill requires super depth".into());
        }
        if let Some(store) = &mut resumed {
            if !Runtime::plan_requires_drafting(store)? {
                return encode(Runtime::resume_plan_review(store)?);
            }
        }
        let methodology = skill
            .map(|path| read_methodology(Path::new(path)))
            .transpose()?;
        for required in ["OPENAI_BASE_URL", "OPENAI_MODEL"] {
            if !std::env::var(required).is_ok_and(|s| !s.trim().is_empty()) {
                return Err(format!("plan draft requires explicit {required}"));
            }
        }
        // Only an explicitly selected drafting route can construct a client.
        let provider = OpenAiCompatProvider::from_env_with_key_name("OPENAI_API_KEY")
            .map_err(|e| e.to_string())?
            .with_retries(0);
        let store = match resumed {
            Some(store) => store,
            None => SessionStore::create_planning_with_depth(dir, worktree, depth)
                .map_err(|e| e.to_string())?,
        };
        return draft_with_store(
            store,
            goal,
            &provider,
            provider.model(),
            methodology.as_deref(),
        );
    }
    if let Some(decision) = decision {
        let (id, rev) = positional[0].split_once('@').ok_or("expected <id>@<rev>")?;
        let rev: u64 = rev.parse().map_err(|_| "invalid plan revision")?;
        if rev == 0 || positional[0] != format!("{id}@{rev}") {
            return Err("invalid plan revision".into());
        }
        let digest = positional[1];
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("expected 64 lowercase hex digest characters".into());
        }
        let feedback = positional.get(2).map(|s| (*s).to_owned());
        if feedback
            .as_ref()
            .is_some_and(|s| vb_agent::policy::contains_credential(s, &["OPENAI_API_KEY".into()]))
        {
            return Err("review feedback contains a configured credential".into());
        }
        return encode(Runtime::decide_plan(
            &mut reopen(id)?,
            rev,
            digest,
            decision,
            feedback,
        )?);
    }
    let store = reopen(positional[0])?;
    if verb == "export" {
        Runtime::export_plan(&store)
    } else {
        encode(Runtime::inspect_plan(&store)?)
    }
}

fn encode(outcome: PlanOutcome) -> Result<String, String> {
    serde_json::to_string(&outcome).map_err(|e| e.to_string())
}

fn read_methodology(path: &Path) -> Result<String, String> {
    let fail = |e: std::io::Error| format!("cannot read Superplan skill: {e}");
    if !std::fs::metadata(path).map_err(fail)?.is_file() {
        return Err("Superplan skill must be a regular file".into());
    }
    let file = std::fs::File::open(path).map_err(fail)?;
    if !file.metadata().map_err(fail)?.is_file() {
        return Err("Superplan skill must be a regular file".into());
    }
    let mut body = String::new();
    file.take(MAX_METHODOLOGY_BYTES as u64 + 1)
        .read_to_string(&mut body)
        .map_err(fail)?;
    if body.len() > MAX_METHODOLOGY_BYTES
        || body.trim().is_empty()
        || body.contains('\0')
        || vb_agent::policy::contains_credential(&body, &["OPENAI_API_KEY".into()])
    {
        return Err("invalid Superplan methodology".into());
    }
    Ok(body)
}

fn draft_with_store(
    store: SessionStore,
    goal: &str,
    provider: &dyn ModelProvider,
    model_id: &str,
    methodology: Option<&str>,
) -> Result<String, String> {
    let depth = store.planning_depth().ok_or("not a planning session")?;
    let worktree = Path::new(store.workspace_root());
    let dir = store
        .jsonl_path()
        .parent()
        .ok_or("missing session directory")?;
    let journal_path =
        vb_agent::journal::allocate_run_journal_path(worktree, dir).map_err(|e| e.to_string())?;
    let cfg = EngineConfig {
        model_id: model_id.to_owned(),
        worktree: worktree.into(),
        index_path: journal_path.with_extension("unused-index"),
        journal_path,
        policy: vb_agent::default_policy(),
        scope_paths: vec![],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: ContextPolicy::TraceFold,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let id = store.session_id().to_owned();
    let mut runtime = Runtime::new_planning(cfg, vec!["OPENAI_API_KEY".into()], store, depth)?;
    encode(
        runtime
            .draft_plan_with_methodology(goal, methodology, provider, &CancellationToken::new())
            .map_err(|e| format!("plan {id}: {e}"))?,
    )
}

pub(super) fn emit(result: Result<String, String>) -> i32 {
    match result {
        Ok(output) => {
            println!("{output}");
            0
        }
        Err(error) => {
            eprintln!("error: {error}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use vb_agent::{session::SessionWriteFault, types::ToolCall, MockProvider};

    #[test]
    fn native_plan_cli_commit_fault_exits_without_projecting_review() {
        // The fault switch exists only in this libtest binary, not the CLI.
        const CHILD: &str = "VB_TEST_PLAN_COMMIT_CHILD";
        const ROOT: &str = "VB_TEST_PLAN_COMMIT_ROOT";
        if let Ok(case) = std::env::var(CHILD) {
            let root = std::path::PathBuf::from(std::env::var_os(ROOT).unwrap());
            let mut store =
                SessionStore::create_planning(&root.join("sessions"), &root.join("worktree"))
                    .unwrap();
            if case == "fault" {
                store.set_write_fault_for_test(SessionWriteFault::FailNextPlanCommit);
            }
            let mut response = MockProvider::text("");
            response.tool_calls.push(ToolCall { extra_content: None, id:"submit".into(), name:"plan_save".into(), args_raw:String::new(), args:json!({
                "expected_rev":null,"document":{"objective":"Inspect","scope_notes":["src"],"strategy_md":"Read only","criteria":[{"id":"C1","check":"Read fixture"}]},"submit_for_review":true
            }) });
            std::process::exit(emit(draft_with_store(
                store,
                "Inspect",
                &MockProvider::new(vec![response]),
                "fixture",
                None,
            )));
        }
        for (case, code) in [("fault", 2), ("control", 0)] {
            let root = tempfile::tempdir().unwrap();
            let workspace = root.path().join("worktree");
            std::fs::create_dir(&workspace).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "plan_cli::tests::native_plan_cli_commit_fault_exits_without_projecting_review",
                    "--nocapture",
                ])
                .env(CHILD, case)
                .env(ROOT, root.path())
                .output()
                .unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert_eq!(out.status.code(), Some(code), "{case}: {stderr}");
            let stdout = String::from_utf8(out.stdout).unwrap();
            let projection = stdout
                .lines()
                .find_map(|line| serde_json::from_str::<Value>(line).ok());
            if case == "fault" {
                assert!(
                    projection.is_none(),
                    "no review projection on a failed commit"
                );
                assert!(
                    stderr.contains("SESSION_WRITE_FAILED")
                        && stderr.contains("injected session write fault")
                );
            } else {
                assert_eq!(projection.unwrap()["review_state"], "in_review");
            }
            let dir = root.path().join("sessions");
            let log = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| p.extension().is_some_and(|ext| ext == "jsonl"))
                .unwrap();
            let text = std::fs::read_to_string(&log).unwrap();
            assert!(text.contains("tool_call_dispatched"));
            assert_eq!(text.contains("plan_revision_committed"), case == "control");
            let reopened = SessionStore::open_for_resume(
                &dir,
                log.file_stem().unwrap().to_str().unwrap(),
                &workspace,
            )
            .unwrap();
            let shown = serde_json::to_value(Runtime::inspect_plan(&reopened).unwrap()).unwrap();
            assert_eq!(
                shown["review_state"],
                if case == "control" {
                    "in_review"
                } else {
                    "empty"
                }
            );
        }
    }
}
