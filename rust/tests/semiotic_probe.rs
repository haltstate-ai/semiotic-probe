// Copyright (c) 2025 Krystal Unity
// SPDX-License-Identifier: AGPL-3.0-only

use haltstate::HaltStateError;
use haltstate_semiotic_probe::{IsolatedProbeHook, SemioticProbeConnection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use chrono::{Duration as ChronoDuration, Utc};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const PROMPT: &str = "INIT\nPARSE ☲ ⇌ ∇ ⊕";
const TENANT: &str = "tenant-a";
const AGENT: &str = "agent-a";
const API_KEY: &str = "high-entropy-test-key";
const SUBJECT: &str = "subject-1";
const REVISION: &str = "revision-1";

#[derive(Clone, Copy)]
enum Mode {
    Pending,
    SubmitRetry,
    WrongAgent,
    TamperedTranscript,
}

struct Fixture {
    base_url: String,
    calls: Arc<Mutex<Vec<String>>>,
    server: thread::JoinHandle<()>,
}

fn connection(base_url: String, calls: Arc<Mutex<Vec<(String, u16)>>>) -> SemioticProbeConnection {
    let hook: IsolatedProbeHook = Arc::new(move |raw, limit| {
        calls.lock().expect("hook calls").push((raw.to_owned(), limit));
        Ok("model-output".to_string())
    });
    SemioticProbeConnection::new(
        TENANT.to_string(),
        API_KEY.to_string(),
        AGENT.to_string(),
        base_url,
        "example-provider".to_string(),
        "test-model".to_string(),
        hook,
    )
    .expect("connection")
}

fn fixture(mode: Mode) -> (Fixture, SemioticProbeConnection, Arc<Mutex<Vec<(String, u16)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
    let base_url = format!("http://{}/ops", listener.local_addr().expect("address"));
    let hook_calls = Arc::new(Mutex::new(Vec::new()));
    let probe = connection(base_url.clone(), hook_calls.clone());
    let public_key = probe.public_key.clone();
    let key_id = probe.key_id.clone();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let captured = calls.clone();
    let server = thread::spawn(move || serve(listener, mode, public_key, key_id, captured));
    (Fixture { base_url, calls, server }, probe, hook_calls)
}

fn serve(listener: TcpListener, mode: Mode, public_key: String, key_id: String, calls: Arc<Mutex<Vec<String>>>) {
    let mut submissions = 0;
    let expected_requests = match mode {
        Mode::Pending => 2,
        Mode::SubmitRetry => 5,
        Mode::WrongAgent => 2,
        Mode::TamperedTranscript => 3,
    };
    for _ in 0..expected_requests {
        let (mut stream, _) = listener.accept().expect("accept fixture request");
        let request = read_request(&mut stream);
        let (head, raw_body) = request.split_once("\r\n\r\n").expect("HTTP body");
        let path = head.split_whitespace().nth(1).expect("request path").to_string();
        let body: Value = serde_json::from_str(raw_body).expect("JSON request");
        assert!(head.to_ascii_lowercase().contains("x-tenant-id: tenant-a"));
        assert!(head.to_ascii_lowercase().contains("x-api-key: high-entropy-test-key"));
        calls.lock().expect("fixture calls").push(path.clone());

        if path.ends_with("/sdk/connect") {
            assert_eq!(body["key_id"], key_id);
            assert_eq!(body["public_key"], public_key);
            let response = match mode {
                Mode::Pending => pending_response(&key_id, &public_key),
                _ => json!({"state":"active", "key_id":key_id, "registry_revision":REVISION, "subject":SUBJECT}),
            };
            respond(&mut stream, 200, response);
        } else if path.ends_with("/enrollment/complete") {
            assert_eq!(body["enrollment_id"], "enroll-1");
            assert!(body["signature"].as_str().unwrap_or_default().len() > 20);
            respond(&mut stream, 200, json!({"enrollment_id":"enroll-1", "state":"active"}));
        } else if path.ends_with("/sdk/poll") {
            let target_agent = if matches!(mode, Mode::WrongAgent) { "other-agent" } else { AGENT };
            respond(&mut stream, 200, json!({"job":{"request":request_envelope(target_agent), "lease_token":"lease-1", "max_output_tokens":128}}));
        } else if path.ends_with("/sdk/prepare") {
            let transcript = transcript(&body, matches!(mode, Mode::TamperedTranscript));
            respond(&mut stream, 200, json!({"prepared_id":"f".repeat(64), "transcript":transcript}));
        } else if path.ends_with("/sdk/submit") {
            submissions += 1;
            if matches!(mode, Mode::SubmitRetry) && submissions == 1 {
                respond(&mut stream, 503, json!({"detail":"retry"}));
            } else {
                respond(&mut stream, 200, json!({"status":"submitted", "prepared_id":"f".repeat(64)}));
            }
        } else {
            panic!("unexpected fixture path {path}");
        }
    }
}

fn pending_response(key_id: &str, public_key: &str) -> Value {
    let challenge = json!({
        "agent_id": AGENT,
        "credential_digest": hex::encode(Sha256::digest(API_KEY.as_bytes())),
        "enrollment_id": "enroll-1",
        "expires_at": "2099-01-01T00:02:00+00:00",
        "key_id": key_id,
        "public_key": public_key,
        "registry_revision": REVISION,
        "schema_version": "haltstate.semiotic.enrollment.v1",
        "semantic_fingerprint": "b".repeat(64),
        "stable_system_config_digest": "d".repeat(64),
        "subject": SUBJECT,
        "tenant_id": TENANT,
        "transport_fingerprint": "c".repeat(64)
    });
    json!({"state":"pending", "key_id":key_id, "subject":SUBJECT, "enrollment_id":"enroll-1", "expires_at":"2099-01-01T00:02:00+00:00", "challenge":serde_json::to_string(&challenge).expect("canonical challenge")})
}

fn request_envelope(agent: &str) -> Value {
    json!({
        "schema_version":"1", "serialization_version":"1", "probe_run_id":"run-1", "attempt":1,
        "nonce":"request-nonce", "issued_at":"2026-01-01T00:00:00+00:00", "expires_at":"2099-01-01T00:02:00+00:00",
        "schedule_reason":"weekly", "target_agent_key":{"tenant_id":TENANT,"logical_agent_id":agent},
        "registry_revision":REVISION, "transport_subject":SUBJECT, "probe_id":"fixed-anchor-v1", "probe_family":"fixed",
        "visible_prompt_utf8":PROMPT, "visible_prompt_digest":hex::encode(Sha256::digest(PROMPT.as_bytes())),
        "challenge_digest":hex::encode(Sha256::digest(PROMPT.as_bytes())), "library_digest":"a".repeat(64),
        "semantic_runtime_fingerprint_at_issue":"b".repeat(64), "transport_binding_fingerprint_at_issue":"c".repeat(64),
        "stable_system_config_digest_at_issue":"d".repeat(64), "request_signer_key_id":"server-key", "signature":"server-signature"
    })
}

fn transcript(prepare: &Value, tampered: bool) -> String {
    let actor_subject = if tampered { "attacker" } else { SUBJECT };
    serde_json::to_string(&json!({
        "schema_version":"1", "serialization_version":"1", "probe_run_id":prepare["probe_run_id"], "attempt":prepare["attempt"], "nonce":prepare["nonce"],
        "target_agent_key":{"tenant_id":TENANT,"logical_agent_id":AGENT}, "actual_responder_agent_key":{"tenant_id":TENANT,"logical_agent_id":AGENT},
        "agent_instance_id":prepare["instance_id"], "authenticated_session_ref":"sdk-https:server-observed-window", "actor_subject_binding":actor_subject,
        "provider":"example-provider", "model":"test-model", "model_revision":"provider-managed-alias", "stable_system_config_digest_actual":"d".repeat(64),
        "adapter_semantic_behavior_version":"haltstate-sdk-isolated-v1", "sampling_parameter_digest":"e".repeat(64), "semantic_runtime_fingerprint_actual":"b".repeat(64),
        "transport_binding_fingerprint_actual":"c".repeat(64), "effective_input_digest":"f".repeat(64),
        "context_control_manifest":{"conversation_history_enabled":false,"probe_memory_enabled":false,"long_term_memory_enabled":false,"retrieval_enabled":false,"tools_enabled":false,"external_io_enabled":false,"side_effects_enabled":false,"training_capture_enabled":false,"evaluation_capture_enabled":false},
        "context_audit_result":"clear", "context_audit_corpus_version":"v1", "context_audit_corpus_digest":"a".repeat(64), "reported_effective_input_token_count":PROMPT.len(), "tokenizer_id":"utf8-byte-upper-bound", "tokenizer_version":"1",
        "started_at":"2026-01-01T00:00:01+00:00", "completed_at":"2026-01-01T00:00:02+00:00", "received_at":"2026-01-01T00:00:02+00:00",
        "provider_content_digest":hex::encode(Sha256::digest("model-output".as_bytes())), "original_provider_response_digest":null, "finish_reason":"stop", "output_truncated":false, "response_signer_key_id":prepare["key_id"]
    })).expect("transcript")
}

fn read_request(stream: &mut TcpStream) -> String {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).expect("read fixture request");
        if read == 0 { break; }
        request.extend_from_slice(&chunk[..read]);
        if let Some(header_end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            let body_start = header_end + 4;
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let length = headers.lines().find_map(|line| line.split_once(':').and_then(|(name, value)| name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().expect("content length")))).unwrap_or(0);
            if request.len() >= body_start + length { break; }
        }
    }
    String::from_utf8(request).expect("UTF-8 fixture request")
}

fn respond(stream: &mut TcpStream, status: u16, body: Value) {
    let body = serde_json::to_string(&body).expect("response JSON");
    let reason = if status == 200 { "OK" } else { "Service Unavailable" };
    let response = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(response.as_bytes()).expect("response write");
}

#[tokio::test]
async fn pending_enrollment_retains_challenge_binding_when_completion_is_minimal() {
    let (fixture, mut probe, _hook_calls) = fixture(Mode::Pending);
    assert_eq!(fixture.base_url, probe.base_url());
    probe.connect().await.expect("pending enrollment completes");
    assert_eq!(probe.registry_revision(), Some(REVISION));
    assert_eq!(probe.subject(), Some(SUBJECT));
    fixture.server.join().expect("fixture server");
}

#[tokio::test]
async fn submit_retry_reuses_cached_output_without_a_second_model_call() {
    let (fixture, mut probe, hook_calls) = fixture(Mode::SubmitRetry);
    probe.poll_once().await.expect_err("first submit is transiently unavailable");
    let result = probe.poll_once().await.expect("cached submit retry").expect("submitted result");
    assert_eq!(result["status"], "submitted");
    assert_eq!(*hook_calls.lock().expect("hook calls"), vec![(PROMPT.to_string(), 128)]);
    assert_eq!(*fixture.calls.lock().expect("fixture calls"), vec![
        "/ops/api/haltstate/semiotic-probe/agents/agent-a/sdk/connect",
        "/ops/api/haltstate/semiotic-probe/agents/agent-a/sdk/poll",
        "/ops/api/haltstate/semiotic-probe/agents/agent-a/sdk/prepare",
        "/ops/api/haltstate/semiotic-probe/agents/agent-a/sdk/submit",
        "/ops/api/haltstate/semiotic-probe/agents/agent-a/sdk/submit",
    ]);
    fixture.server.join().expect("fixture server");
}

#[tokio::test]
async fn invalid_delivery_never_invokes_the_hook_or_submits() {
    for mode in [Mode::WrongAgent, Mode::TamperedTranscript] {
        let (fixture, mut probe, hook_calls) = fixture(mode);
        let error = probe.poll_once().await.expect_err("invalid delivery is rejected");
        assert!(matches!(error, HaltStateError::UnexpectedResponse(_)));
        let paths = fixture.calls.lock().expect("fixture calls").clone();
        if matches!(mode, Mode::WrongAgent) {
            assert!(hook_calls.lock().expect("hook calls").is_empty());
            assert_eq!(paths, vec![
                "/ops/api/haltstate/semiotic-probe/agents/agent-a/sdk/connect",
                "/ops/api/haltstate/semiotic-probe/agents/agent-a/sdk/poll",
            ]);
        } else {
            assert_eq!(hook_calls.lock().expect("hook calls").len(), 1);
            assert!(!paths.iter().any(|path| path.ends_with("/sdk/submit")));
        }
        fixture.server.join().expect("fixture server");
    }
}

#[tokio::test]
async fn expired_pending_output_is_discarded_before_polling_a_new_job() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
    let base_url = format!("http://{}/ops", listener.local_addr().expect("address"));
    let hook_calls = Arc::new(Mutex::new(Vec::new()));
    let probe = connection(base_url, hook_calls.clone());
    let key_id = probe.key_id.clone();
    let public_key = probe.public_key.clone();
    let server = thread::spawn(move || {
        let first_expiry = (Utc::now() + ChronoDuration::seconds(1)).to_rfc3339();
        let mut poll_count = 0;
        for _ in 0..6 {
            let (mut stream, _) = listener.accept().expect("accept fixture request");
            let request = read_request(&mut stream);
            let (head, raw_body) = request.split_once("\r\n\r\n").expect("HTTP body");
            let path = head.split_whitespace().nth(1).expect("path");
            let body: Value = serde_json::from_str(raw_body).expect("JSON body");
            if path.ends_with("/sdk/connect") {
                respond(&mut stream, 200, json!({"state":"active","key_id":key_id,"registry_revision":REVISION,"subject":SUBJECT}));
            } else if path.ends_with("/sdk/poll") {
                poll_count += 1;
                let mut delivery = request_envelope(AGENT);
                if poll_count == 1 {
                    delivery["issued_at"] = json!(Utc::now().to_rfc3339());
                    delivery["expires_at"] = json!(first_expiry);
                }
                respond(&mut stream, 200, json!({"job":{"request":delivery,"lease_token":"lease-1","max_output_tokens":128}}));
            } else if path.ends_with("/sdk/prepare") && poll_count == 1 {
                respond(&mut stream, 503, json!({"detail":"temporary"}));
            } else if path.ends_with("/sdk/prepare") {
                respond(&mut stream, 200, json!({"prepared_id":"f".repeat(64),"transcript":transcript(&body, false)}));
            } else if path.ends_with("/sdk/submit") {
                respond(&mut stream, 200, json!({"status":"submitted","prepared_id":"f".repeat(64)}));
            } else { panic!("unexpected fixture path {path}"); }
        }
        assert_eq!(public_key.len(), 44, "fixture retained derived public key");
    });
    let mut probe = probe;
    probe.poll_once().await.expect_err("first preparation fails before expiry");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(probe.poll_once().await.expect("new job after expiry").expect("submitted")["status"], "submitted");
    assert_eq!(*hook_calls.lock().expect("hook calls"), vec![(PROMPT.to_string(), 128), (PROMPT.to_string(), 128)]);
    server.join().expect("fixture server");
}

#[test]
fn connection_rejects_query_and_fragment_base_urls() {
    for base_url in ["https://haltstate.example/ops?tenant=other", "https://haltstate.example/ops#other"] {
        let hook: IsolatedProbeHook = Arc::new(|_, _| Ok("unused".to_string()));
        assert!(SemioticProbeConnection::new(
            TENANT.to_string(), API_KEY.to_string(), AGENT.to_string(), base_url.to_string(),
            "example-provider".to_string(), "test-model".to_string(), hook,
        ).is_err());
    }
}
