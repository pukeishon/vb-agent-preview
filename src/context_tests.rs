mod context_capacity {
    use super::*;
    use crate::config::{resolve, CliInput, ConfigFile, Snapshot};
    use crate::context::{overhead, ContextCapacity};
    use crate::provider::{ModelProvider, OpenAiCompatProvider, WireApi};
    use crate::types::{CompletionRequest, CompletionResponse, ProviderError};

    const ENDPOINT: &str = "https://api.subq.ai/v1";
    const MODEL: &str = "subq-savant-1.4";

    #[test]
    fn profile_binds_final_allowance_and_rejects_overrides_without_route_leakage() {
        let file: ConfigFile =
            serde_yaml::from_str(include_str!("../examples/provider-profiles.yaml")).unwrap();
        let cli = CliInput {
            profile: Some("subq".into()),
            ..Default::default()
        };
        let configured = |name: &str, value: &str| {
            resolve(&cli, Some(&file), |k| (k == name).then(|| value.to_owned())).unwrap()
        };
        let mut resolved = configured("", "");
        resolved.bind_context(100_000).unwrap();
        let snap = Snapshot::from_resolved(&resolved, false, "test");
        let env = snap.context_envelope.unwrap();
        assert_eq!(env.capacity.window_tokens, 4_194_304);
        assert_eq!(env.output_reserve_tokens, 100_000);
        assert_eq!(
            snap.context_budget + env.output_reserve_tokens + env.safety_tokens,
            env.capacity.window_tokens
        );
        assert_eq!(resolved.context_policy, ContextPolicy::Truncate);
        assert!(configured("", "").bind_context(usize::MAX).is_err());
        assert!(configured("VB_CONTEXT_BUDGET", "4194304")
            .bind_context(100_000)
            .is_err());
        let mut custom = configured("VB_CONTEXT_BUDGET", "70000");
        custom.bind_context(9000).unwrap();
        assert_eq!(custom.context_budget, 70000);
        for (name, value) in [
            ("OPENAI_BASE_URL", "https://api.subq.ai.example/v1"),
            ("OPENAI_MODEL", "subq-savant-latest"),
            ("OPENAI_WIRE_API", "responses"),
        ] {
            let mut other = configured(name, value);
            other.bind_context(100_000).unwrap();
            assert_eq!(other.context_budget, DEFAULT_CONTEXT_BUDGET_TOKENS);
            assert!(other.context_envelope.is_none());
        }
    }

    #[test]
    fn chat_body_reserves_exactly_what_is_sent_without_network() {
        let provider = OpenAiCompatProvider::new(ENDPOINT, "fixture", MODEL).with_stream_chat(true);
        let cap = provider.context_capacity().unwrap();
        let mut req = CompletionRequest {
            messages: vec![json!({"role":"user","content":"Explain this diff"})],
            model_id: MODEL.into(),
            tools: vec![],
            deadline_secs: None,
            max_output_tokens: 0,
        };
        let estimate = estimate_tokens(&req.messages) + overhead(&[], None);
        req.max_output_tokens = cap.window_tokens - cap.envelope(1).safety_tokens - estimate;
        for streaming in [false, true] {
            let wire = provider.prepare_request(&req, None, streaming).unwrap();
            assert_eq!(wire.body["max_tokens"], req.max_output_tokens);
            req.max_output_tokens += 1;
            assert!(provider.prepare_request(&req, None, streaming).is_err());
            req.max_output_tokens -= 1;
        }
        assert!(provider
            .with_wire_api(WireApi::Responses)
            .context_capacity()
            .is_none());
    }

    struct Script(ContextCapacity, MockProvider);
    impl ModelProvider for Script {
        fn context_capacity(&self) -> Option<ContextCapacity> {
            Some(self.0)
        }
        fn complete(
            &self,
            req: &CompletionRequest,
            cancel: &CancellationToken,
        ) -> Result<CompletionResponse, ProviderError> {
            self.1.complete(req, cancel)
        }
    }

    fn history(tmp: &TempDir) -> Runtime {
        let mut rt = base_rt(tmp, default_policy(), ContextPolicy::Truncate, 100_000);
        rt.pinned_prefix = vec![
            json!({"role":"system","content":"host"}),
            json!({"role":"user","content":"goal"}),
        ];
        rt.messages = rt.pinned_prefix.clone();
        rt.messages.push(json!({"role":"assistant","content":"The parser preserves quoted fields but drops the last empty column. Add a regression test for a trailing delimiter and check the round trip."}));
        rt.messages
            .push(json!({"role":"user","content":"What should the expected output be?"}));
        rt.sync_default_origins_for_test();
        rt
    }

    // Move the test window, never pad the prompt. Reserve a smaller per-call cap
    // than the run allowance so a mistaken use of either is observable.
    fn boundary(rt: &Runtime) -> ContextCapacity {
        ContextCapacity {
            window_tokens: estimate_tokens(&rt.messages)
                + overhead(&rt.all_tool_schemas(), None)
                + 1024
                + 256,
            max_output_tokens: Some(256),
        }
    }

    #[test]
    fn verbatim_then_measured_pressure_keeps_pins_and_records_cache_and_projection() {
        let tmp = TempDir::new().unwrap();
        let mut rt = history(&tmp);
        let cap = boundary(&rt);
        let mut answer = MockProvider::text("two columns");
        answer.usage.prompt_tokens = cap.envelope(256).prompt_limit_tokens + 1;
        answer.usage.completion_tokens = 12;
        answer.usage.cache_read_tokens = Some(100);
        let provider = Script(
            cap,
            MockProvider::new(vec![answer, MockProvider::text("done")]),
        );
        let original = rt.messages.clone();
        let cancel = CancellationToken::new();
        let task = simple_contract();
        assert!(rt.complete(&task, &provider, &cancel).is_some());
        assert_eq!(rt.messages, original);
        assert!(rt.complete(&task, &provider, &cancel).is_some());
        let calls = provider.1.requests.lock().unwrap();
        assert_eq!(calls[0].messages, original);
        assert!(calls.iter().all(|req| req.max_output_tokens == 256));
        assert_eq!(&calls[1].messages[..2], &original[..2]);
        assert!(calls[1].messages[2]["content"]
            .as_str()
            .unwrap()
            .contains("truncated"));
        assert_eq!(calls[1].messages.last(), original.last());
        assert_eq!(rt.compactor.target, 100_000);
        let events = rt.journal.entries();
        let models: Vec<_> = events.iter().filter(|e| e.kind == KIND_MODEL).collect();
        assert!(models[0].payload["context"]["reported_prompt_fraction"].is_number());
        assert!(models[0].payload["context"]["reported_cache_read_fraction"].is_number());
        assert_eq!(models[1].payload["context"]["projection_committed"], true);
        assert!(events
            .iter()
            .any(|e| e.payload["event"] == "context_projection_committed"));
        assert!(models[1].payload["context"]["reported_cache_read_fraction"].is_null());
        assert!(events
            .iter()
            .any(|e| e.payload["prior_underestimate_tokens"] == 1));
    }

    #[test]
    fn protected_reasoning_cannot_be_evicted_and_missing_usage_does_not_claim_a_hit() {
        let tmp = TempDir::new().unwrap();
        let mut rt = history(&tmp);
        rt.messages[2]["reasoning_content"] = json!("preserve replay");
        let mut cap = boundary(&rt);
        cap.window_tokens -= 1;
        let provider = Script(cap, MockProvider::new(vec![]));
        let cancel = CancellationToken::new();
        assert!(rt
            .complete(&simple_contract(), &provider, &cancel)
            .is_none());
        assert!(provider.1.requests.lock().unwrap().is_empty());
        assert_eq!(rt.messages[2]["reasoning_content"], "preserve replay");

        let tmp = TempDir::new().unwrap();
        let mut rt = history(&tmp);
        let mut answer = MockProvider::text("unmetered");
        answer.usage.estimated = true;
        answer.usage.prompt_tokens = 10;
        answer.usage.cache_read_tokens = Some(5);
        let provider = Script(boundary(&rt), MockProvider::new(vec![answer]));
        let mut task = simple_contract();
        task.max_budget.max_output_tokens = 50;
        rt.complete(&task, &provider, &cancel).unwrap();
        let log = rt
            .journal
            .entries()
            .iter()
            .find(|e| e.kind == KIND_MODEL)
            .unwrap();
        assert!(log.payload["context"]["reported_prompt_fraction"].is_null());
        assert!(log.payload["context"]["reported_cache_read_fraction"].is_null());
        assert_eq!(rt.output_tokens, 50);
        assert_eq!(provider.1.requests.lock().unwrap()[0].max_output_tokens, 50);
    }

    #[test]
    fn tail_refusal_precedes_commit_and_auxiliary_cannot_bypass_cap() {
        let tmp = TempDir::new().unwrap();
        let mut rt = history(&tmp);
        let cap = boundary(&rt);
        let provider = Script(cap, MockProvider::new(vec![]));
        let cancel = CancellationToken::new();
        let task = simple_contract();
        assert!(rt.complete(&task, &provider, &cancel).is_some());
        let aux = AuxForkRequest {
            kind: AuxCallKind::Judge,
            instruction: "Check the expected output".into(),
            max_output_tokens: 257,
            deadline_secs: None,
            one_shot: None,
            model_override: None,
        };
        assert!(
            matches!(rt.complete_auxiliary_fork(&aux, &provider, &cancel), AuxForkOutcome::Declined { mismatched_fields, .. } if mismatched_fields == ["context_capacity"])
        );
        let original = rt.messages.clone();
        rt.push_volatile_tail_block(json!({"role":"user","content":"Check both Unix and Windows newlines; preserve the empty field and confirm that the record delimiter is not consumed as input data."}));
        assert!(rt.complete(&task, &provider, &cancel).is_none());
        assert_eq!(rt.last_stop_cause(), Some(StopCause::ContextCapacity));
        assert_eq!(provider.1.requests.lock().unwrap().len(), 1);
        assert_eq!(rt.messages, original);
        assert!(!rt
            .journal
            .entries()
            .iter()
            .any(|e| e.payload["event"] == "context_projection_committed"));
        assert!(rt
            .journal
            .entries()
            .iter()
            .any(|e| e.payload["event"] == "context_refused"
                && e.payload["projection_staged"] == true));
    }
}
