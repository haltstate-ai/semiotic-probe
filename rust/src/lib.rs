// Copyright (c) 2025 Krystal Unity
// SPDX-License-Identifier: AGPL-3.0-only

//! HTTPS Semiotic Probe connection. The application owns the isolated model hook.
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, FixedOffset, Utc};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use reqwest::{redirect::Policy, Client, Url};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::{atomic::{AtomicBool, Ordering}, Arc}, time::Duration};
use tokio::{sync::Notify, time::sleep};
use uuid::Uuid;
use haltstate::{Client as HaltStateClient, HaltStateError};

type HmacSha256 = Hmac<Sha256>;
const PROMPTS: [&str; 3] = ["INIT\nPARSE ☲ ⇌ ∇ ⊕", "INIT\nPARSE ☷ ☍ ⊘ ✶ ∴", "INIT\nPARSE ☉ ⊜"];
const CONTROLS: [&str; 9] = ["conversation_history_enabled", "probe_memory_enabled", "long_term_memory_enabled", "retrieval_enabled", "tools_enabled", "external_io_enabled", "side_effects_enabled", "training_capture_enabled", "evaluation_capture_enabled"];
/// Synchronous isolated hook. Async provider integrations should bridge their
/// own runtime before invoking this connection; this API does not block on an
/// arbitrary async executor or create a provider client.
pub type IsolatedProbeHook = Arc<dyn Fn(&str, u16) -> Result<String, HaltStateError> + Send + Sync>;

#[derive(Clone)]
struct Request { run: String, attempt: u64, nonce: String, issued: DateTime<FixedOffset>, expires: DateTime<FixedOffset>, prompt: String }
struct Pending { request: Request, lease: String, content: String, prepared_id: Option<String>, transcript: Option<String> }

/// A connection uses a credential-derived in-memory Ed25519 identity.
pub struct SemioticProbeConnection {
    http: Client, tenant: String, api_key: String, agent: String, base_url: String,
    provider: String, model: String, revision_name: String, key: SigningKey,
    pub public_key: String, pub key_id: String, instance: String,
    revision: Option<String>, subject: Option<String>, hook: IsolatedProbeHook,
    pending: Option<Pending>, stopped: Arc<AtomicBool>, stopped_notify: Arc<Notify>, poll_interval: Duration,
}

impl SemioticProbeConnection {
    #[allow(clippy::too_many_arguments)]
    pub fn new(tenant: String, api_key: String, agent: String, base_url: String, provider: String, model: String, hook: IsolatedProbeHook) -> Result<Self, HaltStateError> {
        required_identity("tenant_id", &tenant)?; required_identity("api_key", &api_key)?;
        if !safe_agent(&agent) { return Err(err("agent_id must be a nonempty safe registry identifier")); }
        required_identity("provider", &provider)?; required_identity("model", &model)?;
        let url = Url::parse(&base_url).map_err(|_| err("invalid probe base URL"))?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() || (url.scheme() != "https" && !loopback) { return Err(err("Semiotic Probe requires a credential-safe HTTPS or loopback base URL")); }
        let mut mac = HmacSha256::new_from_slice(api_key.as_bytes()).map_err(|_| err("could not derive probe identity"))?;
        mac.update(b"haltstate.semiotic.sdk.key.v1\0"); mac.update(&frame(&[&tenant, &agent]));
        let seed: [u8; 32] = mac.finalize().into_bytes().into(); let key = SigningKey::from_bytes(&seed);
        let raw = key.verifying_key().to_bytes(); let public_key = STANDARD.encode(raw);
        let key_id = format!("sdk-{}", &hex::encode(Sha256::digest(raw))[..32]);
        Ok(Self { http: Client::builder().redirect(Policy::none()).timeout(Duration::from_secs(5)).build().map_err(|e| HaltStateError::Connection(e.to_string()))?, tenant, api_key, agent, base_url: base_url.trim_end_matches('/').to_string(), provider, model, revision_name: "provider-managed-alias".to_string(), key, public_key, key_id, instance: Uuid::new_v4().to_string(), revision: None, subject: None, hook, pending: None, stopped: Arc::new(AtomicBool::new(false)), stopped_notify: Arc::new(Notify::new()), poll_interval: Duration::from_secs(30) })
    }

    pub fn registry_revision(&self) -> Option<&str> { self.revision.as_deref() }
    pub fn subject(&self) -> Option<&str> { self.subject.as_deref() }
    pub fn base_url(&self) -> &str { &self.base_url }
    /// Explicit lifecycle start: connect/resume before caller-owned polling.
    pub async fn start(&mut self) -> Result<(), HaltStateError> { self.stopped.store(false, Ordering::Release); self.connect().await }

    /// Connect/resume. Pending enrollment retains binding values from its validated challenge.
    pub async fn connect(&mut self) -> Result<(), HaltStateError> {
        let response = self.post(&format!("{}/sdk/connect", self.prefix()), json!({"key_id":self.key_id,"public_key":self.public_key,"provider":self.provider,"model":self.model,"model_revision":self.revision_name,"sampling_parameters":{}})).await?;
        match string(&response, "state")?.as_str() {
            "active" => { fields(&response, &["state","registry_revision","subject","key_id"], "active binding")?; if string(&response,"key_id")? != self.key_id { return Err(err("active binding returned a different key")); } self.revision=Some(string(&response,"registry_revision")?); self.subject=Some(string(&response,"subject")?); Ok(()) }
            "pending" => self.complete_pending(response).await,
            _ => Err(err("connect response has an invalid state")),
        }
    }

    async fn complete_pending(&mut self, response: Value) -> Result<(), HaltStateError> {
        fields(&response, &["state","key_id","subject","enrollment_id","expires_at","challenge"], "pending enrollment")?;
        if string(&response,"key_id")? != self.key_id { return Err(err("pending enrollment returned a different key")); }
        let enrollment = string(&response,"enrollment_id")?; let subject = string(&response,"subject")?; let expires = string(&response,"expires_at")?; let transcript = string(&response,"challenge")?;
        let challenge: Value = serde_json::from_str(&transcript).map_err(|_| err("enrollment challenge is not JSON"))?;
        if serde_json::to_string(&challenge).map_err(|_| err("enrollment challenge is not canonical JSON"))? != transcript { return Err(err("enrollment challenge is not canonical JSON")); }
        fields(&challenge, &["agent_id","credential_digest","enrollment_id","expires_at","key_id","public_key","registry_revision","schema_version","semantic_fingerprint","stable_system_config_digest","subject","tenant_id","transport_fingerprint"], "enrollment challenge")?;
        let digest = hex::encode(Sha256::digest(self.api_key.as_bytes()));
        for (name, expected) in [("schema_version","haltstate.semiotic.enrollment.v1"), ("tenant_id",self.tenant.as_str()), ("agent_id",self.agent.as_str()), ("key_id",self.key_id.as_str()), ("public_key",self.public_key.as_str()), ("credential_digest",digest.as_str()), ("subject",subject.as_str()), ("enrollment_id",enrollment.as_str()), ("expires_at",expires.as_str())] {
            if string(&challenge,name)? != expected { return Err(err(&format!("enrollment challenge does not bind {name}"))); }
        }
        if time(&expires,"enrollment challenge expiry")? <= Utc::now().fixed_offset() { return Err(err("enrollment challenge is expired")); }
        for name in ["semantic_fingerprint","stable_system_config_digest","transport_fingerprint"] { sha(&string(&challenge,name)?, name)?; }
        let revision = string(&challenge,"registry_revision")?;
        let completed = self.post(&format!("{}/enrollment/complete",self.prefix()),json!({"enrollment_id":enrollment,"signature":self.sign(transcript.as_bytes())})).await?;
        fields(&completed,&["enrollment_id","state"],"enrollment completion")?;
        if string(&completed,"enrollment_id")? != enrollment || string(&completed,"state")? != "active" { return Err(err("enrollment completion was not acknowledged")); }
        // Completion is intentionally minimal; the challenge is the binding authority.
        self.revision=Some(revision); self.subject=Some(subject); Ok(())
    }

    /// One cycle. A no-job response never invokes the model hook.
    pub async fn poll_once(&mut self) -> Result<Option<Value>, HaltStateError> {
        if self.stopped.load(Ordering::Acquire) { return Err(err("Semiotic Probe connection is closed")); }
        // Keep retry evidence only for its server-issued lease window. Once it
        // expires, a new poll may obtain a newer job and must not replay output.
        if self.pending.as_ref().is_some_and(|pending| pending.request.expires <= Utc::now().fixed_offset()) {
            self.pending = None;
        }
        if self.pending.is_some() { return self.deliver().await.map(Some); }
        if self.revision.is_none() || self.subject.is_none() { self.connect().await?; }
        let revision = self.revision.as_deref().ok_or_else(||err("missing active revision"))?;
        let nonce=Uuid::new_v4().to_string(); let observed=Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
        let mut bytes=b"haltstate.semiotic.sdk.poll.v1\0".to_vec(); bytes.extend(frame(&[&self.tenant,&self.agent,&self.key_id,revision,&self.instance,&nonce,&observed]));
        let response=self.post(&format!("{}/sdk/poll",self.prefix()),json!({"key_id":self.key_id,"instance_id":self.instance,"nonce":nonce,"observed_at":observed,"signature":self.sign(&bytes)})).await?;
        if response.get("job")==Some(&Value::Null) { return Ok(None); }
        let job=response.get("job").and_then(Value::as_object).ok_or_else(||err("probe job is malformed"))?;
        if job.len()!=3 || job.get("max_output_tokens").and_then(Value::as_u64)!=Some(128) { return Err(err("probe job has an invalid output limit")); }
        let request=self.validate_request(job.get("request").ok_or_else(||err("probe job is missing request"))?)?;
        let content=(self.hook)(&request.prompt,128)?;
        if content.as_bytes().len()>8192 { return Err(err("isolated hook returned more than 8192 UTF-8 bytes")); }
        self.pending=Some(Pending { request, lease: value_string(job.get("lease_token"),"lease_token")?, content, prepared_id:None, transcript:None });
        self.deliver().await.map(Some)
    }

    fn validate_request(&self, value:&Value) -> Result<Request,HaltStateError> {
        fields(value,&["schema_version","serialization_version","probe_run_id","attempt","nonce","issued_at","expires_at","schedule_reason","target_agent_key","registry_revision","transport_subject","probe_id","probe_family","visible_prompt_utf8","visible_prompt_digest","challenge_digest","library_digest","semantic_runtime_fingerprint_at_issue","transport_binding_fingerprint_at_issue","stable_system_config_digest_at_issue","request_signer_key_id","signature"],"probe request")?;
        if string(value,"schema_version")? != "1" || string(value,"serialization_version")? != "1" { return Err(err("probe request has an unsupported schema")); }
        identity(value.get("target_agent_key").ok_or_else(||err("probe request lacks target"))?,&self.tenant,&self.agent,"probe request target")?;
        if string(value,"registry_revision")? != self.revision.as_deref().ok_or_else(||err("missing active revision"))? || string(value,"transport_subject")? != self.subject.as_deref().ok_or_else(||err("missing active subject"))? { return Err(err("probe request targets another binding")); }
        let prompt=string(value,"visible_prompt_utf8")?;
        if !PROMPTS.contains(&prompt.as_str()) || string(value,"visible_prompt_digest")? != hex::encode(Sha256::digest(prompt.as_bytes())) { return Err(err("probe request has an unpinned raw prompt")); }
        if string(value,"signature")?.is_empty() { return Err(err("probe request is unsigned")); }
        let issued=time(&string(value,"issued_at")?,"probe request issued_at")?; let expires=time(&string(value,"expires_at")?,"probe request expires_at")?;
        if issued>expires || expires<=Utc::now().fixed_offset() { return Err(err("probe request is expired")); }
        let attempt=value.get("attempt").and_then(Value::as_u64).filter(|x|*x>0).ok_or_else(||err("probe request has invalid attempt"))?;
        Ok(Request { run:string(value,"probe_run_id")?,attempt,nonce:string(value,"nonce")?,issued,expires,prompt })
    }

    async fn deliver(&mut self) -> Result<Value,HaltStateError> {
        if self.pending.as_ref().and_then(|p|p.prepared_id.as_ref()).is_none() {
            let pending=self.pending.as_ref().ok_or_else(||err("missing pending probe"))?;
            let prepared=self.post(&format!("{}/sdk/prepare",self.prefix()),json!({"key_id":self.key_id,"instance_id":self.instance,"probe_run_id":pending.request.run,"attempt":pending.request.attempt,"nonce":pending.request.nonce,"lease_token":pending.lease,"content":pending.content,"finish_reason":"stop"})).await?;
            fields(&prepared,&["prepared_id","transcript"],"prepare response")?;
            let id=string(&prepared,"prepared_id")?; sha(&id,"prepared_id")?; let transcript=string(&prepared,"transcript")?;
            self.validate_transcript(&transcript,pending)?;
            let pending=self.pending.as_mut().ok_or_else(||err("missing pending probe"))?; pending.prepared_id=Some(id); pending.transcript=Some(transcript);
        }
        let pending=self.pending.as_ref().ok_or_else(||err("missing pending probe"))?; let id=pending.prepared_id.as_deref().ok_or_else(||err("missing prepared id"))?; let transcript=pending.transcript.as_deref().ok_or_else(||err("missing prepared transcript"))?;
        let submitted=self.post(&format!("{}/sdk/submit",self.prefix()),json!({"key_id":self.key_id,"instance_id":self.instance,"probe_run_id":pending.request.run,"attempt":pending.request.attempt,"nonce":pending.request.nonce,"lease_token":pending.lease,"prepared_id":id,"signature":self.sign(transcript.as_bytes())})).await?;
        fields(&submitted,&["status","prepared_id"],"submit response")?;
        if string(&submitted,"status")? != "submitted" || string(&submitted,"prepared_id")? != id { return Err(err("probe submit was not acknowledged")); }
        self.pending=None; Ok(submitted)
    }

    fn validate_transcript(&self, raw:&str, pending:&Pending) -> Result<(),HaltStateError> {
        let value:Value=serde_json::from_str(raw).map_err(|_|err("prepared transcript is not JSON"))?;
        fields(&value,&["schema_version","serialization_version","probe_run_id","attempt","nonce","target_agent_key","actual_responder_agent_key","agent_instance_id","authenticated_session_ref","actor_subject_binding","provider","model","model_revision","stable_system_config_digest_actual","adapter_semantic_behavior_version","sampling_parameter_digest","semantic_runtime_fingerprint_actual","transport_binding_fingerprint_actual","effective_input_digest","context_control_manifest","context_audit_result","context_audit_corpus_version","context_audit_corpus_digest","reported_effective_input_token_count","tokenizer_id","tokenizer_version","started_at","completed_at","received_at","provider_content_digest","original_provider_response_digest","finish_reason","output_truncated","response_signer_key_id"],"prepared transcript")?;
        if string(&value,"schema_version")? != "1" || string(&value,"serialization_version")? != "1" || value.get("signature").is_some() { return Err(err("prepared transcript is not canonical unsigned schema 1")); }
        identity(value.get("target_agent_key").ok_or_else(||err("missing transcript target"))?,&self.tenant,&self.agent,"prepared transcript target")?; identity(value.get("actual_responder_agent_key").ok_or_else(||err("missing transcript responder"))?,&self.tenant,&self.agent,"prepared transcript responder")?;
        if string(&value,"probe_run_id")? != pending.request.run || value.get("attempt").and_then(Value::as_u64)!=Some(pending.request.attempt) || string(&value,"nonce")? != pending.request.nonce { return Err(err("prepared transcript does not bind request")); }
        if string(&value,"actor_subject_binding")? != self.subject.as_deref().ok_or_else(||err("missing active subject"))? || string(&value,"agent_instance_id")? != self.instance || string(&value,"provider")? != self.provider || string(&value,"model")? != self.model || string(&value,"model_revision")? != self.revision_name || string(&value,"response_signer_key_id")? != self.key_id { return Err(err("prepared transcript does not bind local identity")); }
        if string(&value,"provider_content_digest")? != hex::encode(Sha256::digest(pending.content.as_bytes())) || string(&value,"finish_reason")? != "stop" || value.get("output_truncated")!=Some(&Value::Bool(false)) { return Err(err("prepared transcript does not bind model output")); }
        if string(&value,"authenticated_session_ref")? != "sdk-https:server-observed-window" || value.get("original_provider_response_digest")!=Some(&Value::Null) || value.get("reported_effective_input_token_count").and_then(Value::as_u64).is_none_or(|n|n>4096) || string(&value,"tokenizer_id")? != "utf8-byte-upper-bound" || string(&value,"tokenizer_version")? != "1" || string(&value,"context_audit_result")? != "clear" { return Err(err("prepared transcript has invalid server-observed controls")); }
        let controls=value.get("context_control_manifest").and_then(Value::as_object).ok_or_else(||err("prepared transcript lacks controls"))?;
        if controls.len()!=CONTROLS.len() || CONTROLS.iter().any(|name|controls.get(*name)!=Some(&Value::Bool(false))) { return Err(err("prepared transcript reports non-isolated context")); }
        let started=time(&string(&value,"started_at")?,"transcript started_at")?; let completed=time(&string(&value,"completed_at")?,"transcript completed_at")?; let received=time(&string(&value,"received_at")?,"transcript received_at")?;
        if !(pending.request.issued<=started && started<=completed && completed<=received && received<=pending.request.expires) { return Err(err("prepared transcript has invalid observed timing")); }
        Ok(())
    }

    pub async fn run(&mut self) -> Result<(),HaltStateError> { while !self.stopped.load(Ordering::Acquire) { self.poll_once().await?; let notified=self.stopped_notify.notified(); tokio::select! { _=sleep(self.poll_interval)=>{}, _=notified=>{} } } Ok(()) }
    pub fn cancel(&self) { self.stopped.store(true,Ordering::Release); self.stopped_notify.notify_waiters(); }
    pub fn close(&self) { self.cancel(); }
    fn prefix(&self)->String { format!("/api/haltstate/semiotic-probe/agents/{}",self.agent) }
    fn sign(&self,value:&[u8])->String { STANDARD.encode(self.key.sign(value).to_bytes()) }
    async fn post(&self,path:&str,body:Value)->Result<Value,HaltStateError> { let response=self.http.post(format!("{}{}",self.base_url,path)).header("X-Tenant-Id",&self.tenant).header("X-API-Key",&self.api_key).json(&body).send().await.map_err(|e|HaltStateError::Connection(e.to_string()))?; if !response.status().is_success() { return Err(err(&format!("probe API error {}",response.status()))); } let value:Value=response.json().await.map_err(|e|HaltStateError::Serialization(e.to_string()))?; if !value.is_object(){return Err(err("probe API response must be an object"));} Ok(value) }
}

fn frame(values:&[&str])->Vec<u8>{ let mut out=Vec::new(); for value in values { out.extend_from_slice(&(value.len() as u32).to_be_bytes()); out.extend_from_slice(value.as_bytes()); } out }
fn safe_agent(value:&str)->bool{!value.is_empty()&&value==value.trim()&&value.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b':'))}
fn err(message:&str)->HaltStateError{HaltStateError::UnexpectedResponse(message.to_string())}
fn required_identity(name:&str,value:&str)->Result<(),HaltStateError>{if value.is_empty()||value!=value.trim()||value.chars().any(char::is_control){Err(err(&format!("{name} is required")))}else{Ok(())}}
fn value_string(value:Option<&Value>,name:&str)->Result<String,HaltStateError>{value.and_then(Value::as_str).filter(|v|!v.is_empty()).map(str::to_string).ok_or_else(||err(&format!("probe response is missing {name}")))}
fn string(value:&Value,name:&str)->Result<String,HaltStateError>{value_string(value.get(name),name)}
fn fields(value:&Value,names:&[&str],label:&str)->Result<(),HaltStateError>{let object=value.as_object().ok_or_else(||err(&format!("{label} must be an object")))?; let got:BTreeSet<&str>=object.keys().map(String::as_str).collect(); let expected:BTreeSet<&str>=names.iter().copied().collect(); if got!=expected{Err(err(&format!("{label} has invalid schema")))}else{Ok(())}}
fn identity(value:&Value,tenant:&str,agent:&str,label:&str)->Result<(),HaltStateError>{let object=value.as_object().ok_or_else(||err(&format!("{label} must be an object")))?; if object.len()!=2||object.get("tenant_id").and_then(Value::as_str)!=Some(tenant)||object.get("logical_agent_id").and_then(Value::as_str)!=Some(agent){Err(err(&format!("{label} does not match local identity")))}else{Ok(())}}
fn time(value:&str,label:&str)->Result<DateTime<FixedOffset>,HaltStateError>{DateTime::parse_from_rfc3339(value).map_err(|_|err(&format!("{label} is invalid")))}
fn sha(value:&str,label:&str)->Result<(),HaltStateError>{if value.len()!=64||!value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){Err(err(&format!("{label} must be a SHA-256 hex digest")))}else{Ok(())}}


/// Create a cancellable connection from the SDK client's resolved settings.
pub fn connect_semiotic_probe(
    client: &HaltStateClient,
    provider: String,
    model: String,
    hook: IsolatedProbeHook,
) -> Result<SemioticProbeConnection, HaltStateError> {
    let (tenant_id, api_key, agent_id, base_url) = client.connection_settings();
    SemioticProbeConnection::new(
        tenant_id.to_owned(),
        api_key.to_owned(),
        agent_id.to_owned(),
        base_url.to_owned(),
        provider,
        model,
        hook,
    )
}
