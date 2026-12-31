//! Supervisor-derived local telemetry: no subscriber, payload, peer, or credentials.
use serde::Serialize;
use std::sync::{Arc, Mutex};
const NAMES: [&str; 5] = ["NRF", "CHF", "HSS-S6a", "HSS-Cx", "OCS"];
#[derive(Clone, Copy, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
enum Event {
    Started,
    DatabaseAvailable,
    DatabaseUnavailable,
}
#[derive(Clone, Default)]
pub struct Telemetry(Arc<Mutex<State>>);
#[derive(Default)]
struct State {
    database: Option<bool>,
    probes: u64,
    failures: u64,
    events: Vec<Event>,
    transitions: u64,
    connections: [u64; 5],
    rejected: [u64; 5],
}
#[derive(Serialize)]
struct Service {
    name: &'static str,
    ready: bool,
    dependency: &'static str,
    accepted_connections: Option<u64>,
    failed_connections: Option<u64>,
}
#[derive(Serialize)]
struct Snapshot {
    scope: &'static str,
    database_ready: bool,
    probes: u64,
    failed_probes: u64,
    transitions: u64,
    services: Vec<Service>,
    events: Vec<Event>,
}
impl Telemetry {
    pub fn started() -> Self {
        let result = Self::default();
        if let Ok(mut state) = result.0.lock() {
            state.events.push(Event::Started);
        }
        result
    }
    pub fn probe(&self, ready: bool) {
        if let Ok(mut s) = self.0.lock() {
            s.probes = s.probes.saturating_add(1);
            if !ready {
                s.failures = s.failures.saturating_add(1);
            }
            if s.database != Some(ready) {
                s.transitions = s.transitions.saturating_add(1);
                s.database = Some(ready);
                if s.events.len() == 32 {
                    s.events.remove(0);
                }
                s.events.push(if ready {
                    Event::DatabaseAvailable
                } else {
                    Event::DatabaseUnavailable
                });
            }
        }
    }
    pub fn connection(&self, service: usize, rejected: bool) {
        if !(2..5).contains(&service) {
            return;
        }
        if let Ok(mut s) = self.0.lock() {
            let counters = if rejected {
                &mut s.rejected
            } else {
                &mut s.connections
            };
            counters[service] = counters[service].saturating_add(1);
        }
    }
    fn snapshot(&self) -> Snapshot {
        let s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let ready = s.database == Some(true);
        Snapshot {
            scope: "supervised-listeners-and-shared-db",
            database_ready: ready,
            probes: s.probes,
            failed_probes: s.failures,
            transitions: s.transitions,
            events: s.events.clone(),
            services: NAMES
                .iter()
                .enumerate()
                .map(|(i, name)| Service {
                    name,
                    ready: i == 0 || ready,
                    dependency: if i == 0 {
                        "bound-listener"
                    } else {
                        "bound-listener-and-shared-db"
                    },
                    accepted_connections: (i >= 2).then_some(s.connections[i]),
                    failed_connections: (i >= 2).then_some(s.rejected[i]),
                })
                .collect(),
        }
    }
    pub fn json(&self) -> String {
        serde_json::to_string(&self.snapshot()).expect("fixed telemetry schema")
    }
    pub fn metrics(&self) -> String {
        let s = self.snapshot();
        let mut out=format!("# TYPE icell_db_ready gauge\nicell_db_ready {}\n# TYPE icell_db_probe_total counter\nicell_db_probe_total {}\n# TYPE icell_db_probe_failure_total counter\nicell_db_probe_failure_total {}\n# TYPE icell_service_ready gauge\n",u8::from(s.database_ready),s.probes,s.failed_probes);
        for service in &s.services {
            out.push_str(&format!(
                "icell_service_ready{{service=\"{}\"}} {}\n",
                service.name,
                u8::from(service.ready)
            ));
        }
        out.push_str("# TYPE icell_listener_connection_total counter\n# TYPE icell_listener_connection_failure_total counter\n");
        for service in &s.services {
            if let Some(v) = service.accepted_connections {
                out.push_str(&format!(
                    "icell_listener_connection_total{{service=\"{}\"}} {v}\n",
                    service.name
                ));
            }
            if let Some(v) = service.failed_connections {
                out.push_str(&format!(
                    "icell_listener_connection_failure_total{{service=\"{}\"}} {v}\n",
                    service.name
                ));
            }
        }
        out
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_transition_events_and_metrics() {
        let t = Telemetry::started();
        t.probe(true);
        t.probe(true);
        t.connection(2, false);
        t.connection(2, true);
        t.probe(false);
        let s = t.snapshot();
        assert_eq!(
            s.events,
            [
                Event::Started,
                Event::DatabaseAvailable,
                Event::DatabaseUnavailable
            ]
        );
        assert!(s.services[0].ready);
        assert!(!s.services[2].ready);
        assert_eq!(s.services[2].accepted_connections, Some(1));
        assert_eq!(s.services[0].accepted_connections, None);
        for i in 0..100 {
            t.probe(i % 2 == 0)
        }
        assert_eq!(t.snapshot().events.len(), 32);
        assert!(t
            .metrics()
            .contains("icell_service_ready{service=\"NRF\"} 1"));
        assert!(t
            .metrics()
            .contains("icell_service_ready{service=\"CHF\"} 0"));
        assert!(!t.json().contains("subscriber"));
    }
}
