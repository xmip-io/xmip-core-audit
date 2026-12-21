//! The audit page's transfer JSON, shared by local reads and the operate connection.

use serde_json::{Value, json};

use super::AuditRead;
use crate::audit_chain::Verdict;
use crate::audit_entry::AuditEntry;
use crate::audit_fragment::Fragment;
use crate::audit_query::AuditGroup;

impl AuditRead {
    /// The page as the audit contract's JSON for every surface.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
        "file": json!(self.file),
        "read": json!(self.read),
        "matched": json!(self.matched),
        "offset": json!(self.offset),
        "limit": json!(self.limit),
        "records": self.records.iter().map(record).collect::<Vec<_>>(),
        "groups": self.groups.iter().map(group).collect::<Vec<_>>(),
        "actions": json!(self.actions),
        "chains": self.chains.iter().map(chain).collect::<Vec<_>>(),
        "fragments": self.fragments.iter().map(fragment).collect::<Vec<_>>(),
        "columns": json!(self.columns),
        "categories": json!(crate::audit_category::ALL),
        "severities": json!(self.severities),
        })
    }
}

fn record(entry: &AuditEntry) -> Value {
    let mut said = json!({
        "audit_id": entry.audit_id, "at": entry.at, "program": entry.program,
        "host": entry.host, "process": entry.process, "action": entry.action,
        "phase": entry.phase, "severity": entry.severity, "summary": entry.summary(),
        "categories": entry.categories().names().collect::<Vec<_>>(),
        "scope": entry.scope, "properties": entry.properties,
    });
    for (key, value) in [
        ("location", entry.location.as_deref()),
        ("node", entry.node()),
        ("cluster", entry.cluster()),
        ("message", entry.message.as_deref()),
    ] {
        if let Some(value) = value {
            said[key] = Value::String(value.to_string());
        }
    }
    said
}

/// A writer's audit chain as a verification found it (ADR-0070 clause 5):
/// whose, how many records, whether whole, and the verdict in words.
fn chain(verdict: &Verdict) -> Value {
    json!({
        "writer": verdict.writer, "records": verdict.records, "whole": verdict.whole(),
        "said": verdict.said(),
    })
}

/// Bytes of the file a verification found no whole record in: where, how
/// many, whether sealed by a later append, and what they are in words.
fn fragment(fragment: &Fragment) -> Value {
    json!({
        "offset": fragment.offset, "length": fragment.length, "sealed": fragment.sealed,
        "said": fragment.said(),
    })
}

fn group(group: &AuditGroup) -> Value {
    json!({
        "kind": group.kind, "who": group.who, "count": group.count,
        "warnings": group.warnings, "errors": group.errors, "latest": group.latest,
    })
}
