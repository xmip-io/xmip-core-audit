//! Subjects for audit queries. Classification is a read projection, so
//! historical records keep their original bytes and chain digests.
use crate::audit_entry::AuditEntry;

const FLOW: &str = "Message Flow";
const ROUTING: &str = "Routing";
const EVENT: &str = "Event Subscription";
const PROCESS: &str = "Work Processes";
const STORAGE: &str = "Storage";
const AVAILABILITY: &str = "Availability";
const SECURITY: &str = "Security";
const ADMIN: &str = "Administration";
const PERFORMANCE: &str = "Performance";

/// Display order and accepted query words across all readers.
pub const ALL: [&str; 9] = [
    FLOW,
    ROUTING,
    EVENT,
    PROCESS,
    STORAGE,
    AVAILABILITY,
    SECURITY,
    ADMIN,
    PERFORMANCE,
];

/// Retain the subject and independent performance flag in the file index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Categories {
    subject: Option<&'static str>,
    routing: bool,
    performance: bool,
}

impl Categories {
    pub(crate) fn of(entry: &AuditEntry) -> Self {
        let properties = &entry.properties;
        let stated = properties.get("xmip.category").and_then(|value| {
            ALL.into_iter()
                .find(|name| name.eq_ignore_ascii_case(value))
        });
        let subject = stated
            .filter(|name| *name != PERFORMANCE)
            .or_else(|| subject(&entry.action));
        let performance = stated == Some(PERFORMANCE)
            || subject == Some(PERFORMANCE)
            || properties
                .keys()
                .any(|key| key.starts_with("xmip.performance."));
        Self {
            routing: subject != Some(ROUTING)
                && properties.contains_key("subscription_set_version"),
            subject: subject.filter(|name| *name != PERFORMANCE),
            performance,
        }
    }

    /// The subject followed by Performance where the record carries measurements.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        self.subject
            .into_iter()
            .chain(self.routing.then_some(ROUTING))
            .chain(self.performance.then_some(PERFORMANCE))
    }
}

impl AuditEntry {
    /// Categories of this record, including older records without a declared subject.
    #[must_use]
    pub fn categories(&self) -> Categories {
        self.indexed_categories
            .unwrap_or_else(|| Categories::of(self))
    }
}

// Use declared action families. Never infer a subject from free text,
// the severity, the host name or the identity of the calling program.
fn subject(action: &str) -> Option<&'static str> {
    let family = action.split('.').next()?;
    let normalized;
    let family = if family.bytes().any(|byte| byte.is_ascii_uppercase()) {
        normalized = family.to_ascii_lowercase();
        normalized.as_str()
    } else {
        family
    };
    Some(match family {
        "receive" | "receive-location" | "send" | "send-port" | "message" | "publish"
        | "transform" | "batch" | "debatch" => FLOW,
        "route" | "routing" | "journey" | "subscription" | "subscriptions" | "dmq" => ROUTING,
        "event-subscription" | "event-subscriptions" => EVENT,
        "event"
            if matches!(
                action,
                "event.subscribe"
                    | "event.unsubscribe"
                    | "event.deliver"
                    | "event.refuse"
                    | "event.forward"
                    | "event.pause"
                    | "event.resume"
                    | "event.remove"
                    | "event.stop"
                    | "event.end"
            ) =>
        {
            EVENT
        }
        "process" | "work-process" | "instance" | "instances" => PROCESS,
        "ledger" | "storage" | "database" | "replication" | "checkpoint" => STORAGE,
        "start" | "stop" | "node" | "health" | "failover" | "retry" => AVAILABILITY,
        "identity" | "authenticate" | "authorize" | "certificate" | "secret"
        | "firewall-crossing" | "permission" => SECURITY,
        "setting" | "configure" | "deploy" | "upgrade" | "install" => ADMIN,
        "performance" => PERFORMANCE,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_query::AuditQuery;

    #[test]
    fn a_versioned_publication_is_both_message_flow_and_routing() {
        let mut entry = AuditEntry {
            action: "publish".into(),
            ..AuditEntry::default()
        };
        assert_eq!(entry.categories().names().collect::<Vec<_>>(), [FLOW]);
        entry
            .properties
            .insert("subscription_set_version".into(), "set".into());
        assert_eq!(
            entry.categories().names().collect::<Vec<_>>(),
            [FLOW, ROUTING]
        );
        entry.action = "subscription.loaded".into();
        assert_eq!(entry.categories().names().collect::<Vec<_>>(), [ROUTING]);
    }

    #[test]
    fn subscription_definitions_and_decisions_share_routing_while_events_stand_apart() {
        let mut entry = AuditEntry::default();
        for action in ["subscription.pause", "route.match", "journey.resume"] {
            entry.action = action.into();
            assert_eq!(entry.categories().names().collect::<Vec<_>>(), [ROUTING]);
        }
        for action in [
            "event.subscribe",
            "event.deliver",
            "event.refuse",
            "event.unsubscribe",
        ] {
            entry.action = action.into();
            assert_eq!(entry.categories().names().collect::<Vec<_>>(), [EVENT]);
        }
        entry
            .properties
            .insert("xmip.performance.cpu_ns".into(), "45".into());
        for category in [EVENT, PERFORMANCE] {
            let query = AuditQuery::from_pairs([("category", category)]).expect("category");
            assert!(query.untimed(&entry));
        }
        entry.properties.clear();
        entry
            .properties
            .insert("xmip.category".into(), PERFORMANCE.into());
        assert_eq!(
            entry.categories().names().collect::<Vec<_>>(),
            [EVENT, PERFORMANCE]
        );
        assert!(AuditQuery::from_pairs([("category", "unknown")]).is_err());
    }
}
