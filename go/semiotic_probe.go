// Copyright (c) 2025 Krystal Unity
// SPDX-License-Identifier: AGPL-3.0-only

package semioticprobe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/haltstate-ai/sdk-go"
)

var semioticPrompts = map[string]bool{"INIT\nPARSE ☲ ⇌ ∇ ⊕": true, "INIT\nPARSE ☷ ☍ ⊘ ✶ ∴": true, "INIT\nPARSE ☉ ⊜": true}

// IsolatedProbeHook must make one fresh model call with no history, tools, or side effects.
type IsolatedProbeHook func(rawPrompt string, maxOutputTokens int) (string, error)

type probePending struct {
	job, request                    map[string]any
	content, preparedID, transcript string
}

// SemioticProbeConnection is a cancellable HTTPS adapter-presence and evidence loop.
type SemioticProbeConnection struct {
	baseURL, agentID                                             string
	headers                                                      http.Header
	httpClient                                                   http.Client
	Provider, Model, ModelRevision, PublicKey, KeyID, InstanceID string
	private                                                      ed25519.PrivateKey
	hook                                                         IsolatedProbeHook
	revision, subject                                            string
	interval                                                     time.Duration
	cancel                                                       context.CancelFunc
	pending                                                      *probePending
	lastErr                                                      error
	mu                                                           sync.Mutex
}

func semioticFrame(values ...string) []byte {
	var result bytes.Buffer
	for _, value := range values {
		raw := []byte(value)
		_ = binary.Write(&result, binary.BigEndian, uint32(len(raw)))
		_, _ = result.Write(raw)
	}
	return result.Bytes()
}
func semioticNow() string { return time.Now().UTC().Truncate(time.Second).Format(time.RFC3339) }
func safeProbeAgent(value string) bool {
	if value == "" || value != strings.TrimSpace(value) {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("-_.:", character)) {
			return false
		}
	}
	return true
}
func probeString(value any) (string, bool) {
	result, ok := value.(string)
	return result, ok && result != ""
}
func probeTime(value any) (time.Time, error) {
	raw, ok := probeString(value)
	if !ok {
		return time.Time{}, errors.New("probe envelope timestamp is invalid")
	}
	result, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, errors.New("probe envelope timestamp is invalid")
	}
	return result.UTC(), nil
}
func probeMap(value any) (map[string]any, bool) {
	result, ok := value.(map[string]any)
	return result, ok
}
func sameProbeMap(value any, expected map[string]any) bool {
	actual, ok := probeMap(value)
	return ok && len(actual) == len(expected) && fmt.Sprint(actual["tenant_id"]) == fmt.Sprint(expected["tenant_id"]) && fmt.Sprint(actual["logical_agent_id"]) == fmt.Sprint(expected["logical_agent_id"])
}

// NewSemioticProbeConnection derives the in-memory Ed25519 identity from existing client credentials.
func NewSemioticProbeConnection(client *haltstate.Client, provider, model string, hook IsolatedProbeHook) (*SemioticProbeConnection, error) {
	if client == nil || provider == "" || model == "" || hook == nil {
		return nil, errors.New("valid client, safe agent, model metadata, and isolated hook are required")
	}
	baseURL, agentID, headers, httpClient := client.ConnectionSettings()
	if !safeProbeAgent(agentID) {
		return nil, errors.New("valid client, safe agent, model metadata, and isolated hook are required")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	host := parsed.Hostname()
	if host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Scheme != "https" && host != "localhost" && host != "127.0.0.1" && host != "::1") {
		return nil, errors.New("Semiotic Probe requires an HTTPS endpoint or explicit loopback URL without userinfo, query, or fragment")
	}
	mac := hmac.New(sha256.New, []byte(headers.Get("X-API-Key")))
	_, _ = mac.Write(append([]byte("haltstate.semiotic.sdk.key.v1\x00"), semioticFrame(headers.Get("X-Tenant-Id"), agentID)...))
	seed := mac.Sum(nil)
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	publicB64 := base64.StdEncoding.EncodeToString(public)
	publicHash := sha256.Sum256(public)
	instanceID, err := haltstate.NewUUID()
	if err != nil {
		return nil, err
	}
	return &SemioticProbeConnection{baseURL: baseURL, agentID: agentID, headers: headers, httpClient: httpClient, Provider: provider, Model: model, ModelRevision: "provider-managed-alias", PublicKey: publicB64, KeyID: "sdk-" + fmt.Sprintf("%x", publicHash)[:32], InstanceID: instanceID, private: private, hook: hook, interval: 30 * time.Second}, nil
}

func (p *SemioticProbeConnection) prefix() string {
	return "/api/haltstate/semiotic-probe/agents/" + url.PathEscape(p.agentID)
}
func (p *SemioticProbeConnection) sign(value []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(p.private, value))
}
func (p *SemioticProbeConnection) post(ctx context.Context, path string, body any, out any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	copyClient := p.httpClient
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+path, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	request.Header = p.headers.Clone()
	response, err := copyClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("probe API error %d", response.StatusCode)
	}
	if err := json.NewDecoder(response.Body).Decode(out); err != nil {
		return errors.New("probe API returned invalid JSON")
	}
	return nil
}

// Connect resumes an exact active binding or completes the server's signed pending enrollment.
func (p *SemioticProbeConnection) Connect(ctx context.Context) error {
	var raw map[string]any
	if err := p.post(ctx, p.prefix()+"/sdk/connect", map[string]any{"key_id": p.KeyID, "public_key": p.PublicKey, "provider": p.Provider, "model": p.Model, "model_revision": p.ModelRevision, "sampling_parameters": map[string]any{}}, &raw); err != nil {
		return err
	}
	state, _ := raw["state"].(string)
	if state == "active" {
		revision, rok := probeString(raw["registry_revision"])
		subject, sok := probeString(raw["subject"])
		keyID, kok := probeString(raw["key_id"])
		if !rok || !sok || !kok || keyID != p.KeyID {
			return errors.New("invalid active probe binding")
		}
		p.revision, p.subject = revision, subject
		return nil
	}
	if state != "pending" {
		return errors.New("connect response has invalid state")
	}
	challenge, ok := probeString(raw["challenge"])
	if !ok {
		return errors.New("enrollment challenge is not canonical JSON")
	}
	var value map[string]any
	if json.Unmarshal([]byte(challenge), &value) != nil {
		return errors.New("enrollment challenge is not canonical JSON")
	}
	subject, sok := probeString(raw["subject"])
	enrollment, eok := probeString(raw["enrollment_id"])
	expiry, xok := probeString(raw["expires_at"])
	keyID, kok := probeString(raw["key_id"])
	if !sok || !eok || !xok || !kok {
		return errors.New("pending enrollment response is incomplete")
	}
	expected := map[string]string{"tenant_id": p.headers.Get("X-Tenant-Id"), "agent_id": p.agentID, "key_id": p.KeyID, "public_key": p.PublicKey, "subject": subject, "enrollment_id": enrollment, "expires_at": expiry}
	for name, want := range expected {
		got, valid := probeString(value[name])
		if !valid || got != want {
			return fmt.Errorf("enrollment challenge does not bind %s", name)
		}
	}
	if keyID != p.KeyID {
		return errors.New("pending enrollment returned a different key")
	}
	credential := fmt.Sprintf("%x", sha256.Sum256([]byte(p.headers.Get("X-API-Key"))))
	gotCredential, valid := probeString(value["credential_digest"])
	if !valid || gotCredential != credential {
		return errors.New("enrollment challenge does not bind current credential")
	}
	revision, valid := probeString(value["registry_revision"])
	if !valid {
		return errors.New("enrollment challenge does not bind registry revision")
	}
	if expiryTime, err := probeTime(value["expires_at"]); err != nil || !expiryTime.After(time.Now().UTC()) {
		return errors.New("enrollment challenge is expired")
	}
	var completed map[string]any
	if err := p.post(ctx, p.prefix()+"/enrollment/complete", map[string]any{"enrollment_id": enrollment, "signature": p.sign([]byte(challenge))}, &completed); err != nil {
		return err
	}
	completedID, iok := probeString(completed["enrollment_id"])
	completedState, _ := completed["state"].(string)
	if !iok || completedID != enrollment || completedState != "active" {
		return errors.New("enrollment completion was not acknowledged")
	}
	p.revision, p.subject = revision, subject
	return nil
}

// PollOnce performs exactly one cycle. A nil result means no probe was due.
func (p *SemioticProbeConnection) PollOnce(ctx context.Context) (map[string]any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending != nil {
		expires, err := probeTime(p.pending.request["expires_at"])
		if err != nil || !expires.After(time.Now().UTC()) {
			p.pending = nil
		} else {
			return p.submitPending(ctx)
		}
	}
	if p.revision == "" {
		if err := p.Connect(ctx); err != nil {
			return nil, err
		}
	}
	nonce, err := haltstate.NewUUID()
	if err != nil {
		return nil, err
	}
	observed := semioticNow()
	signature := p.sign(append([]byte("haltstate.semiotic.sdk.poll.v1\x00"), semioticFrame(p.headers.Get("X-Tenant-Id"), p.agentID, p.KeyID, p.revision, p.InstanceID, nonce, observed)...))
	var poll map[string]any
	if err := p.post(ctx, p.prefix()+"/sdk/poll", map[string]any{"key_id": p.KeyID, "instance_id": p.InstanceID, "nonce": nonce, "observed_at": observed, "signature": signature}, &poll); err != nil {
		return nil, err
	}
	if poll["job"] == nil {
		return nil, nil
	}
	job, ok := probeMap(poll["job"])
	if !ok {
		return nil, errors.New("probe job is malformed")
	}
	lease, ok := probeString(job["lease_token"])
	if !ok || lease == "" || fmt.Sprint(job["max_output_tokens"]) != "128" {
		return nil, errors.New("probe job is malformed")
	}
	request, err := p.validateRequest(job["request"])
	if err != nil {
		return nil, err
	}
	content, err := p.hook(request["visible_prompt_utf8"].(string), 128)
	if err != nil {
		return nil, err
	}
	if len([]byte(content)) > 8192 {
		return nil, errors.New("invalid isolated output")
	}
	p.pending = &probePending{job: job, request: request, content: content}
	return p.preparePending(ctx)
}

func (p *SemioticProbeConnection) preparePending(ctx context.Context) (map[string]any, error) {
	pending := p.pending
	request := pending.request
	var prepared map[string]any
	if err := p.post(ctx, p.prefix()+"/sdk/prepare", map[string]any{"key_id": p.KeyID, "instance_id": p.InstanceID, "probe_run_id": request["probe_run_id"], "attempt": request["attempt"], "nonce": request["nonce"], "lease_token": pending.job["lease_token"], "content": pending.content, "finish_reason": "stop"}, &prepared); err != nil {
		return nil, err
	}
	preparedID, iok := probeString(prepared["prepared_id"])
	transcript, tok := probeString(prepared["transcript"])
	if !iok || !tok {
		return nil, errors.New("missing prepared transcript")
	}
	if err := p.validateTranscript(transcript, request, pending.content); err != nil {
		return nil, err
	}
	pending.preparedID, pending.transcript = preparedID, transcript
	return p.submitPending(ctx)
}
func (p *SemioticProbeConnection) submitPending(ctx context.Context) (map[string]any, error) {
	pending := p.pending
	if pending.preparedID == "" {
		return p.preparePending(ctx)
	}
	request := pending.request
	var submitted map[string]any
	if err := p.post(ctx, p.prefix()+"/sdk/submit", map[string]any{"key_id": p.KeyID, "instance_id": p.InstanceID, "probe_run_id": request["probe_run_id"], "attempt": request["attempt"], "nonce": request["nonce"], "lease_token": pending.job["lease_token"], "prepared_id": pending.preparedID, "signature": p.sign([]byte(pending.transcript))}, &submitted); err != nil {
		return nil, err
	}
	if submitted["status"] != "submitted" || submitted["prepared_id"] != pending.preparedID {
		return nil, errors.New("probe submit was not acknowledged")
	}
	p.pending = nil
	return submitted, nil
}

func (p *SemioticProbeConnection) validateRequest(value any) (map[string]any, error) {
	request, ok := probeMap(value)
	if !ok || request["schema_version"] != "1" || request["serialization_version"] != "1" {
		return nil, errors.New("probe request has an unsupported schema")
	}
	target := map[string]any{"tenant_id": p.headers.Get("X-Tenant-Id"), "logical_agent_id": p.agentID}
	if !sameProbeMap(request["target_agent_key"], target) || request["registry_revision"] != p.revision || request["transport_subject"] != p.subject {
		return nil, errors.New("probe request targets another agent binding")
	}
	prompt, ok := probeString(request["visible_prompt_utf8"])
	digest, valid := probeString(request["visible_prompt_digest"])
	if !ok || !valid || !semioticPrompts[prompt] || digest != fmt.Sprintf("%x", sha256.Sum256([]byte(prompt))) {
		return nil, errors.New("probe request has an unpinned raw prompt")
	}
	if _, ok := probeString(request["signature"]); !ok {
		return nil, errors.New("probe request is expired or unsigned")
	}
	for _, field := range []string{"probe_run_id", "nonce", "issued_at", "expires_at"} {
		if _, ok := probeString(request[field]); !ok {
			return nil, errors.New("probe request is incomplete")
		}
	}
	if _, ok := request["attempt"].(float64); !ok {
		return nil, errors.New("probe request is incomplete")
	}
	expiry, err := probeTime(request["expires_at"])
	if err != nil || !expiry.After(time.Now().UTC()) {
		return nil, errors.New("probe request is expired or unsigned")
	}
	return request, nil
}
func (p *SemioticProbeConnection) validateTranscript(raw string, request map[string]any, content string) error {
	var envelope map[string]any
	if json.Unmarshal([]byte(raw), &envelope) != nil {
		return errors.New("prepared transcript is not JSON")
	}
	if envelope["schema_version"] != "1" || envelope["serialization_version"] != "1" {
		return errors.New("prepared transcript is not unsigned schema 1")
	}
	if _, present := envelope["signature"]; present {
		return errors.New("prepared transcript is not unsigned schema 1")
	}
	target := map[string]any{"tenant_id": p.headers.Get("X-Tenant-Id"), "logical_agent_id": p.agentID}
	if !sameProbeMap(envelope["target_agent_key"], target) || !sameProbeMap(envelope["actual_responder_agent_key"], target) {
		return errors.New("prepared transcript targets another agent")
	}
	for _, name := range []string{"probe_run_id", "attempt", "nonce"} {
		if fmt.Sprint(envelope[name]) != fmt.Sprint(request[name]) {
			return errors.New("prepared transcript does not bind the request")
		}
	}
	if envelope["actor_subject_binding"] != p.subject || envelope["agent_instance_id"] != p.InstanceID || envelope["provider"] != p.Provider || envelope["model"] != p.Model || envelope["model_revision"] != p.ModelRevision || envelope["response_signer_key_id"] != p.KeyID {
		return errors.New("prepared transcript does not bind local identity")
	}
	if envelope["provider_content_digest"] != fmt.Sprintf("%x", sha256.Sum256([]byte(content))) || envelope["finish_reason"] != "stop" || envelope["output_truncated"] != false {
		return errors.New("prepared transcript does not bind model output")
	}
	if envelope["authenticated_session_ref"] != "sdk-https:server-observed-window" || envelope["original_provider_response_digest"] != nil || envelope["context_audit_result"] != "clear" {
		return errors.New("prepared transcript has invalid server-observed controls")
	}
	tokens, ok := envelope["reported_effective_input_token_count"].(float64)
	if !ok || tokens < 0 || tokens > 4096 {
		return errors.New("prepared transcript has invalid server-observed controls")
	}
	controls, ok := probeMap(envelope["context_control_manifest"])
	expectedControls := map[string]bool{"conversation_history_enabled": true, "probe_memory_enabled": true, "long_term_memory_enabled": true, "retrieval_enabled": true, "tools_enabled": true, "external_io_enabled": true, "side_effects_enabled": true, "training_capture_enabled": true, "evaluation_capture_enabled": true}
	if !ok || len(controls) != len(expectedControls) {
		return errors.New("prepared transcript reports non-isolated context")
	}
	for name, flag := range controls {
		if !expectedControls[name] || flag != false {
			return errors.New("prepared transcript reports non-isolated context")
		}
	}
	issued, err := probeTime(request["issued_at"])
	if err != nil {
		return errors.New("prepared transcript has invalid observed timing")
	}
	expires, err := probeTime(request["expires_at"])
	if err != nil {
		return errors.New("prepared transcript has invalid observed timing")
	}
	started, err := probeTime(envelope["started_at"])
	if err != nil {
		return errors.New("prepared transcript has invalid observed timing")
	}
	completed, err := probeTime(envelope["completed_at"])
	if err != nil {
		return errors.New("prepared transcript has invalid observed timing")
	}
	received, err := probeTime(envelope["received_at"])
	if err != nil || started.Before(issued) || completed.Before(started) || received.Before(completed) || received.After(expires) {
		return errors.New("prepared transcript has invalid observed timing")
	}
	return nil
}

func (p *SemioticProbeConnection) Start(ctx context.Context) {
	p.mu.Lock()
	if p.cancel != nil {
		p.mu.Unlock()
		return
	}
	loop, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.mu.Unlock()
	go func() {
		ticker := time.NewTicker(p.interval)
		defer ticker.Stop()
		for {
			_, err := p.PollOnce(loop)
			p.recordBackgroundError(err)
			select {
			case <-loop.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
func (p *SemioticProbeConnection) recordBackgroundError(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastErr = err
}

// LastError reports the most recent background-cycle failure, if any.
func (p *SemioticProbeConnection) LastError() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastErr
}
func (p *SemioticProbeConnection) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
}

// ConnectSemioticProbe creates and starts a connection using the SDK client.
func ConnectSemioticProbe(client *haltstate.Client, provider, model string, hook IsolatedProbeHook) (*SemioticProbeConnection, error) {
	connection, err := NewSemioticProbeConnection(client, provider, model, hook)
	if err == nil {
		connection.Start(context.Background())
	}
	return connection, err
}
