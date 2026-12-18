//! Operator-only adapter for metadata. It does not construct a Runtime or a provider.
use std::{collections::BTreeMap, path::Path};

use vb_agent::managed_tasks::{Handoff, TaskChange};
use vb_agent::session::SessionStore;

pub(super) struct ManagedRequest<'a> {
    pub verb: &'a str,
    pub dir: &'a Path,
    pub manager: &'a str,
    pub id: &'a str,
    pub digest: Option<&'a str>,
    pub goal_policy: Option<vb_agent::managed_evidence::GoalPolicy>,
}

const USAGE: &str =
    "Usage (all commands require --worktree <dir> --session-dir <outside-worktree>):\n\
    vb-agent task init [--manager <existing-v4-id>]\n\
    vb-agent task <list|recover> --manager <session-id>\n\
    vb-agent task <show|ready|cancel> --manager <session-id> --id <task-id>\n\
    vb-agent task create --manager <session-id> --id <task-id> --objective <text>\n\
        [--agent <id>] [--assignee <id>] [--claim <text>] [--provenance <text>]\n\
    vb-agent task <link|unlink> --manager <session-id> --id <task-id> --dependency <task-id>\n\
    vb-agent task reconcile --manager <session-id> --id <task-id> [--retire <run-id>]\n\
    vb-agent task <bind|start|resume> --manager <session-id> --id <task-id> --manifest <file>\n\
        --provider openai --approval-mode full --authorize-verification yes\n\
        [--model <model>] [--spec-digest <sha256> (required for start/resume)]\n\
    Goal Mode: use goal-bind with --goal-policy <json-file>, then goal-start or goal-resume with the exact digest.";

pub(super) fn run(args: &[String]) -> Result<String, String> {
    if args.is_empty() || matches!(args, [arg] if arg == "--help") {
        return Ok(USAGE.into());
    }
    let (verb, args) = args.split_first().ok_or(USAGE)?;
    let allowed: &[&str] = match verb.as_str() {
        "init" => &["--manager"],
        "list" | "recover" => &["--manager"],
        "reconcile" => &["--manager", "--id", "--retire"],
        "show" | "ready" | "cancel" => &["--manager", "--id"],
        "link" | "unlink" => &["--manager", "--id", "--dependency"],
        "create" => &[
            "--manager",
            "--id",
            "--objective",
            "--agent",
            "--assignee",
            "--claim",
            "--provenance",
        ],
        _ => {
            return Err(format!(
                "task manager records metadata only; unsupported task command {verb:?}"
            ))
        }
    };
    let mut options = BTreeMap::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        if !matches!(flag, "--worktree" | "--session-dir") && !allowed.contains(&flag) {
            return Err(format!("{flag:?} is not allowed in task {verb}"));
        }
        let value = args
            .next()
            .filter(|s| !s.starts_with("--") && !s.trim().is_empty())
            .ok_or_else(|| format!("{flag} requires a value"))?;
        if options.insert(flag, value).is_some() {
            return Err(format!("duplicate {flag}"));
        }
    }
    let required = |flag: &str| {
        options
            .get(flag)
            .copied()
            .ok_or_else(|| format!("{flag} is required"))
    };
    let worktree = Path::new(required("--worktree")?);
    let dir = Path::new(required("--session-dir")?);
    if verb == "init" {
        let store =
            SessionStore::designate_task_manager(dir, worktree, options.get("--manager").copied())
                .map_err(|e| e.to_string())?;
        return serde_json::to_string(&store.task_board(None).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string());
    }
    let id = || required("--id").map(str::to_owned);
    let dependency = || required("--dependency").map(str::to_owned);
    let optional = |flag| options.get(flag).map(|v| (*v).to_owned());
    let change = match verb.as_str() {
        "create" => Some(TaskChange::Create {
            id: id()?,
            objective: required("--objective")?.into(),
            handoff: Handoff {
                agent: optional("--agent"),
                assignee: optional("--assignee"),
                claim: optional("--claim"),
                provenance: optional("--provenance"),
            },
        }),
        "link" => Some(TaskChange::Link {
            id: id()?,
            dependency: dependency()?,
        }),
        "unlink" => Some(TaskChange::Unlink {
            id: id()?,
            dependency: dependency()?,
        }),
        "ready" => Some(TaskChange::Ready { id: id()? }),
        "cancel" => Some(TaskChange::Cancel { id: id()? }),
        _ => None,
    };
    if let Some(TaskChange::Create {
        objective, handoff, ..
    }) = &change
    {
        if [
            Some(objective),
            handoff.claim.as_ref(),
            handoff.provenance.as_ref(),
            handoff.agent.as_ref(),
            handoff.assignee.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| vb_agent::policy::contains_credential(s, &[]))
        {
            return Err("task metadata contains a configured credential".into());
        }
    }
    let mut store = SessionStore::open_for_resume(dir, required("--manager")?, worktree)
        .map_err(|e| e.to_string())?;
    if verb == "reconcile" {
        let id = required("--id")?;
        let view = if let Some(run_id) = options.get("--retire") {
            vb_agent::Runtime::retire_managed_task(&mut store, id, run_id)?
        } else {
            vb_agent::Runtime::reconcile_managed_task(&mut store, id)?
        };
        return serde_json::to_string(&view).map_err(|e| e.to_string());
    }
    let mut filter = if verb == "show" { Some(id()?) } else { None };
    if let Some(change) = change {
        filter = Some(change.id().to_owned());
        store
            .commit_task_change(change)
            .map_err(|e| e.to_string())?;
    }
    let repair = if verb == "recover" {
        store.recover_task_manager().map_err(|e| e.to_string())?
    } else {
        None
    };
    let mut view = store
        .task_board(filter.as_deref())
        .map_err(|e| e.to_string())?;
    view.repair = repair;
    serde_json::to_string(&view).map_err(|e| e.to_string())
}

pub(super) fn dispatch(args: &[String]) -> Result<(), super::ConfigError> {
    match args.first().map(String::as_str) {
        Some(verb @ ("bind" | "start" | "resume" | "goal-bind" | "goal-start" | "goal-resume")) => {
            // PC-6a C1: Managed execution requires built-in ReAct and must
            // reject a strategy policy at startup with a clear error.
            if args[1..]
                .iter()
                .any(|a| a == "--strategy-policy" || a.starts_with("--strategy-policy="))
            {
                return Err(super::ConfigError::Session(
                    "managed execution requires built-in ReAct and does not admit --strategy-policy"
                        .into(),
                ));
            }
            if std::env::var_os("VB_STRATEGY_POLICY")
                .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
            {
                return Err(super::ConfigError::Session(
                    "managed execution requires built-in ReAct and does not admit VB_STRATEGY_POLICY"
                        .into(),
                ));
            }
            let mut flags = BTreeMap::new();
            let mut exec = Vec::new();
            let mut pairs = args[1..].chunks_exact(2);
            for pair in &mut pairs {
                let key = pair[0].as_str();
                let value = pair[1].as_str();
                if value.is_empty() || value.starts_with("--") || flags.insert(key, value).is_some()
                {
                    return Err(super::ConfigError::Session(
                        "invalid or duplicate managed option".into(),
                    ));
                }
                match key {
                    "--manager" | "--id" | "--session-dir" | "--spec-digest" | "--goal-policy" => {}
                    "--manifest"
                    | "--worktree"
                    | "--provider"
                    | "--model"
                    | "--approval-mode"
                    | "--authorize-verification" => exec.extend_from_slice(pair),
                    _ => {
                        return Err(super::ConfigError::Session(format!(
                            "unsupported managed option {key}"
                        )))
                    }
                }
            }
            let err = || {
                super::ConfigError::Session("task manager records metadata only without an explicit managed run; explicit managed start requires --manifest, --provider openai, --approval-mode full, --authorize-verification yes and exact --spec-digest (start/resume)".into())
            };
            if !pairs.remainder().is_empty()
                || !flags.contains_key("--manifest")
                || !flags.contains_key("--worktree")
                || flags.get("--provider") != Some(&"openai")
                || flags.get("--approval-mode") != Some(&"full")
                || flags.get("--authorize-verification") != Some(&"yes")
                || (!matches!(verb, "bind" | "goal-bind")) != flags.contains_key("--spec-digest")
                || (verb == "goal-bind") != flags.contains_key("--goal-policy")
            {
                return Err(err());
            }
            let request = ManagedRequest {
                verb,
                dir: Path::new(*flags.get("--session-dir").ok_or_else(err)?),
                manager: flags.get("--manager").ok_or_else(err)?,
                id: flags.get("--id").ok_or_else(err)?,
                digest: flags.get("--spec-digest").copied(),
                goal_policy: flags
                    .get("--goal-policy")
                    .map(|path| read_goal_policy(Path::new(path)))
                    .transpose()?,
            };
            exec.push("--no-session".into());
            super::run_inner(&exec, super::Mode::Run, Some(request))
        }
        _ => run(args)
            .map(|out| println!("{out}"))
            .map_err(super::ConfigError::Session),
    }
}

fn read_goal_policy(
    path: &Path,
) -> Result<vb_agent::managed_evidence::GoalPolicy, super::ConfigError> {
    use std::io::Read;
    let invalid = || {
        super::ConfigError::Session(
            "invalid goal policy: expected bounded JSON with criteria and limits".into(),
        )
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| invalid())?
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() > 8192 {
        return Err(invalid());
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}
