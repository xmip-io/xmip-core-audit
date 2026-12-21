//! [`ProgramAudit`]: how a Xmip program audits what it does (ADR-0062
//! clause 1) — a host that started and stopped, an act an operator took
//! through it, every failure and an unhandled one first.
//!
//! A Rust program holds one; a .NET program and PowerShell reach the same
//! one through the runtime's library (`xmip_operate.h` section 9). Every
//! record is kept by policy — a program's acts are few and every one
//! matters — by the sink the program that runs handed in as it started,
//! every Xmip program's being `xmip-core-audit-file`'s file sink, or by the
//! operating system's log it handed in ([`crate::operating_system_log`])
//! where there is none or the sink cannot keep a record. Which sink and
//! which log, audit does not know: it holds each by its seam.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use xcore::{AuditId, Clock, ExecutionPhase, IdGenerator, Severity, SystemClock, UuidV7Generator};

use crate::audit_record::AuditRecord;
use crate::emit::{Audit, AuditOutcome};
use crate::keeper;
use crate::origin::Origin;
use crate::redaction::without_credentials;
use crate::{AuditError, AuditSink, MinimumSeverityPolicy};

/// A program's own acts keep everything.
const EVERYTHING: MinimumSeverityPolicy = MinimumSeverityPolicy {
    minimum: Severity::Information,
};

/// One program's audit: who it is and where its records go.
#[derive(Clone)]
pub struct ProgramAudit {
    origin: Origin,
    /// Where the process declared it belongs, once; shared by every clone,
    /// the panic hook's among them, so a record made anywhere after the
    /// declaration carries it.
    location: Arc<OnceLock<String>>,
    /// The sink the program handed in, shared by every clone.
    sink: Option<Arc<dyn AuditSink>>,
}

impl fmt::Debug for ProgramAudit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProgramAudit")
            .field("origin", &self.origin)
            .field("location", &self.location)
            .field("sink", &self.sink.is_some())
            .finish()
    }
}

/// One sanitized program record. A transactional writer can persist this
/// identity and timestamp before handing the same record to the program sink.
#[derive(Debug)]
pub struct Prepared(AuditRecord);

impl Prepared {
    /// The record to include in a Storage transaction.
    #[must_use]
    pub fn record(&self) -> &AuditRecord {
        &self.0
    }
}

impl ProgramAudit {
    /// Read this program's audit sink, never a path supplied by a remote caller.
    ///
    /// # Errors
    /// An unsupported reader, a refused query, or unreadable storage.
    pub fn read_cluster(
        &self,
        query: &[(String, String)],
    ) -> Result<crate::audit_read::AuditRead, crate::audit_read::Unread> {
        use crate::audit_query::{AuditQuery, scope_of};
        use crate::audit_read::Unread;
        use node::Scope;

        let denied = || {
            Unread::Refused(
                "REFUSED: audit records must belong to this node's declared cluster.".to_string(),
            )
        };
        let location = self.location().ok_or_else(denied)?;
        let scope = Scope::new(location);
        if scope.segments().next().is_none() {
            return Err(denied());
        }
        let boundary = scope_of(scope.segments().take(1));
        let mut asked = AuditQuery::from_pairs(
            query
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        )
        .map_err(Unread::Refused)?;
        if asked
            .location
            .as_deref()
            .is_some_and(|at| !Scope::new(&boundary).contains(Scope::new(at)))
        {
            return Err(denied());
        }
        asked.location.get_or_insert_with(|| boundary.clone());
        let read = self
            .sink
            .as_ref()
            .and_then(|sink| sink.read(&asked))
            .unwrap_or_else(|| {
                Err(Unread::Refused(
                    "REFUSED: this node's audit sink does not support reading records.".to_string(),
                ))
            })?;
        // A record lookup deliberately ignores browsing filters. Its result
        // must still stay inside the connected cluster's mandatory boundary.
        if read.records.iter().any(|entry| {
            entry
                .location
                .as_deref()
                .is_none_or(|at| !Scope::new(&boundary).contains(Scope::new(at)))
        }) {
            return Err(denied());
        }
        Ok(read)
    }

    /// `program` in this process, its records kept by `sink`, the one the
    /// program that runs hands in as it starts; with none, every record goes
    /// to the operating system's log.
    #[must_use]
    pub fn new(program: &str, sink: Option<impl AuditSink + 'static>) -> Self {
        Self {
            origin: Origin::here(program),
            location: Arc::new(OnceLock::new()),
            sink: sink.map(|sink| Arc::new(sink) as Arc<dyn AuditSink>),
        }
    }

    /// Say where the process belongs — the location it declares (ADR-0053
    /// clause 3), `xmip:///<cluster>/node/<node>` for a node — on every
    /// record this audit and each of its clones makes from now on, so a
    /// reader knows whose a record is without reading the program's name
    /// (ADR-0062, amendment 2026-09-29). A process declares once: the first location
    /// stands, and a blank one is none.
    pub fn locate(&self, location: &str) {
        let location = location.trim();
        if !location.is_empty() {
            self.location.get_or_init(|| location.to_owned());
        }
    }

    /// The location every record carries, once the process declared one.
    #[must_use]
    pub fn location(&self) -> Option<&str> {
        self.location.get().map(String::as_str)
    }

    /// Where a record made now says it came from: the program, its host and
    /// process and the location it declared. A record
    /// this audit does not keep itself — one written to Xmip Storage, where
    /// a node's Publication is audited (ADR-0062, amendment 2026-10-01) —
    /// carries it, so a reader groups it with the program's own.
    #[must_use]
    pub fn origin(&self) -> Origin {
        Origin {
            location: self.location.get().cloned(),
            ..self.origin.clone()
        }
    }

    /// Record one act, after everything handed to the [`keeper`] before it:
    /// a program's records are kept in the order it made them. An address's
    /// user and password never reach the record, in the message or in a
    /// property ([`without_credentials`]).
    ///
    /// # Errors
    /// Neither the sink nor the operating system's log kept it.
    pub fn record(
        &self,
        action: &str,
        phase: ExecutionPhase,
        severity: Severity,
        message: Option<&str>,
        properties: BTreeMap<String, String>,
    ) -> Result<AuditOutcome, AuditError> {
        keeper::settle();
        self.emit_prepared(&self.prepare(action, phase, severity, message, properties))
    }

    /// Build a sanitized record without publishing an uncommitted outcome.
    #[must_use]
    pub fn prepare(
        &self,
        action: &str,
        phase: ExecutionPhase,
        severity: Severity,
        message: Option<&str>,
        mut properties: BTreeMap<String, String>,
    ) -> Prepared {
        // A value is replaced only where it held a user part.
        for value in properties.values_mut() {
            if let Cow::Owned(without) = without_credentials(value) {
                *value = without;
            }
        }
        let record = AuditRecord {
            audit_id: AuditId::new(UuidV7Generator.next_u128()),
            origin: self.origin(),
            scope: None,
            action: action.to_string(),
            phase,
            severity,
            timestamp_unix_nanos: SystemClock.unix_timestamp_nanos(),
            message: message.map(|message| without_credentials(message).into_owned()),
            properties,
        };
        Prepared(record)
    }

    /// Use a node's own scope for routing, including in a process hosting
    /// several nodes. Other users of the program sink keep their scope.
    #[must_use]
    pub fn for_node(&self, node: &str) -> Self {
        let local = Self {
            location: Arc::new(OnceLock::new()),
            ..self.clone()
        };
        local.locate(node);
        local
    }

    /// Deliver a durable routing summary, checking an uncertain previous
    /// write by its original ID when the sink supports reading.
    ///
    /// # Errors
    /// The record differs from its stored form, or the sink cannot confirm it.
    pub fn deliver_summary(
        &self,
        id: u128,
        body: &[u8],
        uncertain: bool,
    ) -> Result<(), AuditError> {
        let invalid = || AuditError::new("invalid Work Process routing summary");
        let entry = crate::audit_entry::parse(body)
            .entries
            .pop()
            .ok_or_else(invalid)?;
        if entry.location.as_deref() != self.location() || entry.action != "subscription.routed" {
            return Err(invalid());
        }
        let record = AuditRecord {
            audit_id: AuditId::new(id),
            origin: Origin {
                program: entry.program,
                host: entry.host,
                process: entry
                    .process
                    .parse()
                    .map_err(|_invalid_process| invalid())?,
                location: entry.location,
            },
            scope: None,
            action: entry.action,
            phase: ExecutionPhase::Finished,
            severity: Severity::Information,
            timestamp_unix_nanos: entry.at_nanos,
            message: None,
            properties: entry.properties,
        };
        if record.toml().as_bytes() != body {
            return Err(invalid());
        }
        if uncertain && let Some(sink) = &self.sink {
            let query = crate::audit_query::AuditQuery {
                record: Some(entry.audit_id.clone()),
                limit: 1,
                ..Default::default()
            };
            if let Some(read) = sink.read(&query) {
                let read = read.map_err(|why| {
                    AuditError::new(format!("Audit delivery lookup failed: {why:?}"))
                })?;
                if read
                    .records
                    .iter()
                    .any(|r| r.audit_id == entry.audit_id && r.location == record.origin.location)
                {
                    return Ok(());
                }
            }
        }
        match self.emit_prepared(&Prepared(record))? {
            AuditOutcome::OperatingSystem { reason, .. } if self.sink.is_some() => {
                Err(AuditError::new(reason))
            }
            AuditOutcome::Suppressed => Err(AuditError::new("Audit delivery suppressed")),
            _ => Ok(()),
        }
    }

    /// Publish the original ID and timestamp after Storage confirms the write.
    ///
    /// # Errors
    /// Neither the sink nor the operating system's log kept it.
    pub fn emit_prepared(&self, prepared: &Prepared) -> Result<AuditOutcome, AuditError> {
        Audit::new(&EVERYTHING, self.sink.as_deref()).emit(&prepared.0)
    }

    /// Record that the program failed: `action`, the Failure phase, Error.
    ///
    /// # Errors
    /// As [`Self::record`].
    pub fn failed(&self, action: &str, message: &str) -> Result<AuditOutcome, AuditError> {
        self.record(
            action,
            ExecutionPhase::Failure,
            Severity::Error,
            Some(message),
            BTreeMap::new(),
        )
    }

    /// Audit every panic in this process as an unhandled failure, then let
    /// the panic go on as it would have.
    pub fn watch_panics(&self) {
        let audit = self.clone();
        let previous = std::panic::take_hook();

        std::panic::set_hook(Box::new(move |panic| {
            // A panic inside the panic hook aborts, so nothing here unwraps.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "sink and log both refused; the previous hook still prints the panic"
            )]
            let _ = audit.failed("unhandled", &panic.to_string());
            previous(panic);
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use xcore::lock::Locked;

    /// A sink that keeps what it is handed, for the test to read.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<AuditRecord>>>);

    impl AuditSink for Kept {
        fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.locked().push(record.clone());
            Ok(())
        }
    }

    impl Kept {
        /// Every record kept, as its TOML table.
        fn text(&self) -> String {
            self.0
                .lock()
                .expect("kept")
                .iter()
                .map(AuditRecord::toml)
                .collect()
        }
    }

    #[test]
    fn a_program_records_into_the_sink_it_was_handed() {
        let kept = Kept::default();
        let audit = ProgramAudit::new("probe", Some(kept.clone()));

        let outcome = audit
            .record(
                "start",
                ExecutionPhase::Begin,
                Severity::Information,
                Some("started"),
                BTreeMap::from([("url".to_string(), "http://127.0.0.1:5087".to_string())]),
            )
            .expect("recorded");

        assert_eq!(outcome, AuditOutcome::Persisted);
        let text = kept.text();
        assert!(text.contains("program = \"probe\""), "{text}");
        assert!(!text.contains("location"), "none declared: {text}");
        assert!(
            text.contains("\"url\" = \"http://127.0.0.1:5087\""),
            "{text}"
        );
    }

    #[test]
    fn a_located_program_puts_its_location_on_every_record() {
        let kept = Kept::default();
        let audit = ProgramAudit::new("probe", Some(kept.clone()));
        let earlier = audit.clone();
        let cluster = configure::fixture::test_cluster();
        let at = cluster.node_scope(0);
        audit.locate(&format!(" {at} "));
        audit.locate(&format!("xmip:///{}", cluster.other()));

        assert_eq!(audit.location(), Some(at.as_str()), "the first stands");
        earlier
            .failed("publish", "could not")
            .expect("a clone made before carries it too");
        audit
            .record(
                "stop",
                ExecutionPhase::Finished,
                Severity::Information,
                None,
                BTreeMap::new(),
            )
            .expect("recorded");

        let text = kept.text();
        assert_eq!(
            text.matches(&format!("location = \"{at}\"")).count(),
            2,
            "{text}"
        );
        let blank = ProgramAudit::new("probe", None::<Kept>);
        blank.locate("  ");
        assert_eq!(blank.location(), None);
    }
}
