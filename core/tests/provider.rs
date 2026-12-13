use rentnerproxy_app_crowdsec::{
    Acceptance, ApprovedBatch, DecisionEvidence, DecisionSource, HostGrants, LogSink,
    MAX_GRANTED_HOSTS, MAX_LOG_ENTRIES, MAX_REQUEST_BYTES, Provider, RequestError,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};

#[derive(Default)]
struct Sink {
    receipts: BTreeMap<String, [u8; 32]>,
    calls: usize,
    stored_events: usize,
    lose_reply: bool,
}

impl LogSink for Sink {
    fn accept(&mut self, batch: ApprovedBatch<'_>) -> Acceptance {
        self.calls += 1;
        if let Some(previous) = self.receipts.get(batch.batch_id) {
            return if previous == &batch.digest {
                Acceptance::AlreadyStored
            } else {
                Acceptance::Conflict
            };
        }
        self.receipts.insert(batch.batch_id.into(), batch.digest);
        self.stored_events += batch.entries.len();
        if self.lose_reply {
            self.lose_reply = false;
            Acceptance::Unavailable
        } else {
            Acceptance::Stored
        }
    }
}

struct Source {
    evidence: DecisionEvidence,
    queries: Vec<(String, IpAddr)>,
}

impl Default for Source {
    fn default() -> Self {
        Self {
            evidence: DecisionEvidence::Unavailable {
                cached_block: false,
            },
            queries: Vec::new(),
        }
    }
}

impl DecisionSource for Source {
    fn evaluate(&mut self, proxy_host_id: &str, client_address: IpAddr) -> DecisionEvidence {
        self.queries.push((proxy_host_id.into(), client_address));
        self.evidence
    }
}

fn request(payload: Value) -> Value {
    json!({"profile": "crowdsec", "payload": payload})
}

fn event(host: &str) -> Value {
    json!({
        "proxyHostId":host, "observedAt":"2026-02-28T13:14:15.012Z",
        "clientAddress":"192.0.2.3", "status":403
    })
}

fn batch(id: &str, entries: Vec<Value>) -> Value {
    request(json!({"action":"consumeLogs","batchId":id,"entries":entries}))
}

fn evaluation(host: &str, address: &str) -> Value {
    request(json!({"action":"evaluate","proxyHostId":host,"clientAddress":address}))
}

struct TestProvider {
    provider: Provider,
    grants: HostGrants,
    sink: Sink,
    source: Source,
}

impl TestProvider {
    fn new() -> Self {
        Self {
            provider: Provider::default(),
            grants: HostGrants::from_platform(["host-a", "host-b"]).unwrap(),
            sink: Sink::default(),
            source: Source::default(),
        }
    }

    fn send(&mut self, value: &Value) -> Result<Value, RequestError> {
        self.send_bytes(&serde_json::to_vec(value).unwrap())
    }

    fn send_bytes(&mut self, bytes: &[u8]) -> Result<Value, RequestError> {
        self.provider
            .handle(bytes, &self.grants, &mut self.sink, &mut self.source)
            .map(|result| serde_json::to_value(result).unwrap())
    }
}

#[test]
fn admits_only_complete_projected_batches_for_currently_granted_hosts() {
    let mut test = TestProvider::new();
    let mut shadow = event("host-a");
    shadow["headers"] = json!({"X-Synthetic-Header":"must never be delivered"});
    let requests = [
        batch("ok", vec![]),
        batch("ok", vec![event("host-a"); MAX_LOG_ENTRIES + 1]),
        batch("ok", vec![shadow]),
        batch("UNKNOWN!", vec![event("host-a")]),
        json!({"profile":"crowdsec","payload":{"action":"evaluate","proxyHostId":"host-a","clientAddress":"host.invalid"}}),
        json!({"profile":"crowdsec","grants":["other"],"payload":{"action":"evaluate","proxyHostId":"host-a","clientAddress":"192.0.2.3"}}),
    ];
    for request in requests {
        assert_eq!(test.send(&request), Err(RequestError::InvalidRequest));
    }
    assert_eq!(
        test.send_bytes(&vec![b' '; MAX_REQUEST_BYTES + 1]),
        Err(RequestError::InvalidRequest)
    );
    assert_eq!(
        test.send(&batch("mixed", vec![event("host-a"), event("unowned")])),
        Err(RequestError::HostNotGranted)
    );
    assert_eq!(test.sink.calls, 0);
    assert!(test.source.queries.is_empty());

    assert_eq!(
        test.send(&batch("valid", vec![event("host-a"); MAX_LOG_ENTRIES])),
        Ok(request(
            json!({"action":"consumeLogs","batchId":"valid","outcome":"processed"})
        ))
    );
    assert_eq!(test.sink.stored_events, MAX_LOG_ENTRIES);

    test.grants = HostGrants::from_platform(["host-b"]).unwrap();
    assert_eq!(
        test.send(&batch("valid", vec![event("host-a"); MAX_LOG_ENTRIES])),
        Err(RequestError::HostNotGranted)
    );
    assert_eq!(
        test.sink.calls, 1,
        "an old receipt cannot skip current authorization"
    );
}

#[test]
fn validates_calendar_time_status_and_wire_types_before_calling_the_sink() {
    let mut test = TestProvider::new();
    for timestamp in [
        "2026-02-29T13:14:15.012Z",
        "2026-02-28T13:14:60.012Z",
        "2026-02-28T13:14:15Z",
        "2026-02-28T13:14:15.012+00:00",
    ] {
        let mut row = event("host-a");
        row["observedAt"] = json!(timestamp);
        assert_eq!(
            test.send(&batch("batch", vec![row])),
            Err(RequestError::InvalidRequest)
        );
    }
    for value in [json!(99), json!(600), json!(200.5), json!("200")] {
        let mut row = event("host-a");
        row["status"] = value;
        assert_eq!(
            test.send(&batch("batch", vec![row])),
            Err(RequestError::InvalidRequest)
        );
    }
    assert_eq!(test.sink.calls, 0);
    let mut row = event("host-a");
    row["status"] = json!(200.0);
    assert!(test.send(&batch("batch", vec![row])).is_ok());
    assert_eq!(test.sink.calls, 1);
    assert_eq!(
        HostGrants::from_platform(["Host-A"]).err(),
        Some(RequestError::InvalidGrants)
    );
    assert_eq!(
        HostGrants::from_platform(std::iter::repeat_n("host-a", MAX_GRANTED_HOSTS + 1)).err(),
        Some(RequestError::InvalidGrants)
    );
}

#[test]
fn a_lost_commit_receipt_and_a_restart_do_not_duplicate_logs() {
    let mut test = TestProvider::new();
    test.sink.lose_reply = true;
    let original = batch("same", vec![event("host-a")]);
    let replacement = batch("same", vec![event("host-b")]);
    assert_eq!(
        test.send(&original),
        Ok(request(
            json!({"action":"consumeLogs","batchId":"same","outcome":"unavailable"})
        ))
    );
    assert_eq!(test.send(&replacement), Err(RequestError::BatchConflict));
    assert_eq!(test.sink.calls, 1);
    let processed = request(json!({"action":"consumeLogs","batchId":"same","outcome":"processed"}));
    assert_eq!(test.send(&original), Ok(processed.clone()));
    assert_eq!(test.send(&original), Ok(processed.clone()));
    assert_eq!(test.sink.calls, 2);

    test.provider = Provider::default();
    assert_eq!(test.send(&replacement), Err(RequestError::BatchConflict));
    assert_eq!(test.send(&original), Ok(processed));
    assert_eq!(test.sink.calls, 4);
    assert_eq!(test.sink.stored_events, 1);
}

fn decision(outcome: &str, allowed: bool, cached_block: bool) -> Value {
    request(json!({
        "action":"evaluate",
        "decision":{"outcome":outcome,"allowed":allowed,"cachedBlock":cached_block}
    }))
}

#[test]
fn outages_never_allow_and_blocks_are_exactly_scoped_until_confirmed_clear() {
    let mut test = TestProvider::new();
    let check = evaluation("host-a", "192.0.2.3");
    assert_eq!(test.send(&check), Ok(decision("unavailable", false, false)));
    test.source.evidence = DecisionEvidence::ConfirmedDeny;
    assert_eq!(test.send(&check), Ok(decision("deny", false, true)));
    test.source.evidence = DecisionEvidence::Unavailable {
        cached_block: false,
    };
    assert_eq!(test.send(&check), Ok(decision("unavailable", false, true)));
    assert_eq!(
        test.send(&evaluation("host-a", "::ffff:192.0.2.3")),
        Ok(decision("unavailable", false, true))
    );
    for request in [
        evaluation("host-b", "192.0.2.3"),
        evaluation("host-a", "192.0.2.4"),
    ] {
        assert_eq!(
            test.send(&request),
            Ok(decision("unavailable", false, false))
        );
    }
    assert_eq!(
        test.send(&evaluation("unowned", "192.0.2.3")),
        Err(RequestError::HostNotGranted)
    );
    assert_eq!(test.source.queries.len(), 6);

    test.provider = Provider::default();
    test.source.evidence = DecisionEvidence::Unavailable { cached_block: true };
    assert_eq!(test.send(&check), Ok(decision("unavailable", false, true)));
    test.source.evidence = DecisionEvidence::Unavailable {
        cached_block: false,
    };
    assert_eq!(test.send(&check), Ok(decision("unavailable", false, true)));

    test.source.evidence = DecisionEvidence::ConfirmedAllow;
    assert_eq!(test.send(&check), Ok(decision("allow", true, false)));
    test.source.evidence = DecisionEvidence::Unavailable {
        cached_block: false,
    };
    assert_eq!(test.send(&check), Ok(decision("unavailable", false, false)));
}

#[test]
fn the_runtime_can_wrap_the_result_exactly_once_without_exposing_log_entries() {
    let mut test = TestProvider::new();
    let input = batch("accepted", vec![event("host-a")]);
    let response = test
        .provider
        .handle(
            &serde_json::to_vec(&input).unwrap(),
            &test.grants,
            &mut test.sink,
            &mut test.source,
        )
        .unwrap();
    let payload = serde_json::to_value(response.payload()).unwrap();
    assert_eq!(
        payload,
        json!({"action":"consumeLogs","batchId":"accepted","outcome":"processed"})
    );
    assert_eq!(request(payload), serde_json::to_value(response).unwrap());
}

#[test]
fn revocation_blocks_cached_and_fresh_decisions_and_regrant_preserves_known_blocks() {
    let mut test = TestProvider::new();
    test.source.evidence = DecisionEvidence::ConfirmedDeny;
    let input = evaluation("host-a", "2001:db8::1");
    assert_eq!(test.send(&input), Ok(decision("deny", false, true)));
    test.grants = HostGrants::from_platform(["host-b"]).unwrap();
    test.source.evidence = DecisionEvidence::ConfirmedAllow;
    assert_eq!(test.send(&input), Err(RequestError::HostNotGranted));
    assert_eq!(test.source.queries.len(), 1);
    test.grants = HostGrants::from_platform(["host-a"]).unwrap();
    test.source.evidence = DecisionEvidence::Unavailable {
        cached_block: false,
    };
    assert_eq!(test.send(&input), Ok(decision("unavailable", false, true)));
}
