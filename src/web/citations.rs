//! Run-scoped deterministic web citation registry (REV1 §1.4).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::types::{now_ms, sha256_hex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebCitation {
    pub ref_id: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub retrieved_at_ms: u64,
    pub backend_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
}

/// Deterministic, secret-free citation registry scoped to one run.
#[derive(Debug, Default)]
pub struct CitationRegistry {
    run_namespace: String,
    by_ref: HashMap<String, WebCitation>,
}

impl CitationRegistry {
    pub fn new(run_namespace: String) -> Self {
        Self {
            run_namespace,
            by_ref: HashMap::new(),
        }
    }

    /// Compute the deterministic `web_<sha256_16>` identifier for a canonical URL.
    pub fn ref_id_for_url(&self, canonical_url: &str) -> String {
        let digest = sha256_hex(format!("{}\n{}", self.run_namespace, canonical_url).as_bytes());
        format!("web_{}", &digest[..16])
    }

    pub fn register(
        &mut self,
        requested_url: &str,
        final_url: &str,
        title: Option<String>,
        backend_id: &str,
        artifact_id: Option<String>,
    ) -> WebCitation {
        let ref_id = self.ref_id_for_url(final_url);
        let citation = WebCitation {
            ref_id: ref_id.clone(),
            url: requested_url.to_string(),
            final_url: Some(final_url.to_string()),
            title,
            retrieved_at_ms: now_ms(),
            backend_id: backend_id.to_string(),
            artifact_id,
        };
        self.by_ref.insert(ref_id, citation.clone());
        citation
    }

    pub fn resolve_ref(&self, ref_id: &str) -> Option<&WebCitation> {
        self.by_ref.get(ref_id)
    }

    pub fn len(&self) -> usize {
        self.by_ref.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_ref.is_empty()
    }
}
