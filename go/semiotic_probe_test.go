// Copyright (c) 2025 Krystal Unity
// SPDX-License-Identifier: AGPL-3.0-only

package semioticprobe

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/haltstate-ai/sdk-go"
)

const probePrompt = "INIT\nPARSE ☲ ⇌ ∇ ⊕"

type probeFixture struct {
	p                                                                             *SemioticProbeConnection
	pending, retrySubmit, tamper, partialControls, nullSignature, noJob, redirect bool
	calls                                                                         map[string]int
	server                                                                        *httptest.Server
}

func newProbeFixture(p *SemioticProbeConnection) *probeFixture {
	f := &probeFixture{p: p, calls: map[string]int{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	return f
}
func (f *probeFixture) close() { f.server.Close() }
func (f *probeFixture) request() map[string]any {
	now := time.Now().UTC().Truncate(time.Second)
	return map[string]any{"schema_version": "1", "serialization_version": "1", "probe_run_id": "run-1", "attempt": 1, "nonce": "request-nonce", "issued_at": now.Format(time.RFC3339), "expires_at": now.Add(time.Minute).Format(time.RFC3339), "target_agent_key": map[string]any{"tenant_id": "tenant-a", "logical_agent_id": "agent-a"}, "registry_revision": "revision-1", "transport_subject": "subject-1", "visible_prompt_utf8": probePrompt, "visible_prompt_digest": fmt.Sprintf("%x", sha256.Sum256([]byte(probePrompt))), "signature": "server-signature"}
}
func (f *probeFixture) transcript(request map[string]any, content string) string {
	now := time.Now().UTC().Truncate(time.Second)
	controls := map[string]any{}
	for _, name := range []string{"conversation_history_enabled", "probe_memory_enabled", "long_term_memory_enabled", "retrieval_enabled", "tools_enabled", "external_io_enabled", "side_effects_enabled", "training_capture_enabled", "evaluation_capture_enabled"} {
		controls[name] = false
	}
	value := map[string]any{"schema_version": "1", "serialization_version": "1", "probe_run_id": "run-1", "attempt": 1, "nonce": "request-nonce", "target_agent_key": request["target_agent_key"], "actual_responder_agent_key": request["target_agent_key"], "agent_instance_id": f.p.InstanceID, "authenticated_session_ref": "sdk-https:server-observed-window", "actor_subject_binding": "subject-1", "provider": "example-provider", "model": "test-model", "model_revision": "provider-managed-alias", "response_signer_key_id": f.p.KeyID, "context_control_manifest": controls, "context_audit_result": "clear", "reported_effective_input_token_count": len([]byte(probePrompt)), "original_provider_response_digest": nil, "started_at": now.Format(time.RFC3339), "completed_at": now.Format(time.RFC3339), "received_at": now.Format(time.RFC3339), "provider_content_digest": fmt.Sprintf("%x", sha256.Sum256([]byte(content))), "finish_reason": "stop", "output_truncated": false}
	if f.nullSignature {
		value["signature"] = nil
	}
	if f.tamper {
		value["actor_subject_binding"] = "attacker"
	}
	if f.partialControls {
		delete(controls, "tools_enabled")
	}
	raw, _ := json.Marshal(value)
	return string(raw)
}
func (f *probeFixture) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Tenant-Id") != "tenant-a" || r.Header.Get("X-API-Key") != "test-key" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var payload map[string]any
	_ = json.NewDecoder(r.Body).Decode(&payload)
	w.Header().Set("Content-Type", "application/json")
	write := func(status int, value any) { w.WriteHeader(status); _ = json.NewEncoder(w).Encode(value) }
	switch {
	case strings.HasSuffix(r.URL.Path, "/sdk/connect"):
		f.calls["connect"]++
		if f.redirect {
			w.Header().Set("Location", "/credential-target")
			write(http.StatusFound, map[string]any{})
			return
		}
		if f.pending {
			expires := time.Now().UTC().Add(time.Minute).Truncate(time.Second).Format(time.RFC3339)
			challenge, _ := json.Marshal(map[string]any{"schema_version": "haltstate.semiotic.enrollment.v1", "tenant_id": "tenant-a", "agent_id": "agent-a", "key_id": f.p.KeyID, "public_key": f.p.PublicKey, "credential_digest": fmt.Sprintf("%x", sha256.Sum256([]byte("test-key"))), "subject": "subject-1", "enrollment_id": "enroll-1", "registry_revision": "revision-1", "expires_at": expires})
			write(http.StatusOK, map[string]any{"state": "pending", "key_id": f.p.KeyID, "subject": "subject-1", "enrollment_id": "enroll-1", "expires_at": expires, "challenge": string(challenge)})
			return
		}
		write(http.StatusOK, map[string]any{"state": "active", "key_id": f.p.KeyID, "registry_revision": "revision-1", "subject": "subject-1"})
	case strings.HasSuffix(r.URL.Path, "/enrollment/complete"):
		f.calls["complete"]++
		write(http.StatusOK, map[string]any{"enrollment_id": "enroll-1", "state": "active"})
	case strings.HasSuffix(r.URL.Path, "/sdk/poll"):
		f.calls["poll"]++
		if f.noJob {
			write(http.StatusOK, map[string]any{"job": nil})
			return
		}
		write(http.StatusOK, map[string]any{"job": map[string]any{"request": f.request(), "lease_token": "lease-1", "max_output_tokens": 128}})
	case strings.HasSuffix(r.URL.Path, "/sdk/prepare"):
		f.calls["prepare"]++
		write(http.StatusOK, map[string]any{"prepared_id": "prepared-1", "transcript": f.transcript(f.request(), fmt.Sprint(payload["content"]))})
	case strings.HasSuffix(r.URL.Path, "/sdk/submit"):
		f.calls["submit"]++
		if f.retrySubmit && f.calls["submit"] == 1 {
			write(http.StatusServiceUnavailable, map[string]any{"detail": "retry"})
			return
		}
		write(http.StatusOK, map[string]any{"status": "submitted", "prepared_id": "prepared-1"})
	case strings.HasSuffix(r.URL.Path, "/credential-target"):
		f.calls["redirect_target"]++
		write(http.StatusOK, map[string]any{})
	default:
		write(http.StatusNotFound, map[string]any{})
	}
}
func newFixtureConnection(t *testing.T, hook IsolatedProbeHook) (*SemioticProbeConnection, *probeFixture) {
	t.Helper()
	client, err := haltstate.NewClient(haltstate.Config{TenantID: "tenant-a", APIKey: "test-key", BaseURL: "http://127.0.0.1:1/ops", AgentID: "agent-a"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewSemioticProbeConnection(client, "example-provider", "test-model", hook)
	if err != nil {
		t.Fatal(err)
	}
	f := newProbeFixture(p)
	p.baseURL = f.server.URL + "/ops"
	return p, f
}
func TestSemioticProbePendingEnrollmentRetainsChallengeBindingWhenCompletionIsMinimal(t *testing.T) {
	p, f := newFixtureConnection(t, func(string, int) (string, error) { return "unused", nil })
	defer f.close()
	f.pending = true
	if err := p.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.revision != "revision-1" || p.subject != "subject-1" || f.calls["complete"] != 1 {
		t.Fatalf("binding=%q/%q complete=%d", p.revision, p.subject, f.calls["complete"])
	}
}
func TestSemioticProbeNoDueJobDoesNotInvokeHook(t *testing.T) {
	calls := 0
	p, f := newFixtureConnection(t, func(string, int) (string, error) { calls++; return "output", nil })
	defer f.close()
	f.noJob = true
	result, err := p.PollOnce(context.Background())
	if err != nil || result != nil || calls != 0 {
		t.Fatalf("result=%v error=%v hook=%d", result, err, calls)
	}
}
func TestSemioticProbeSubmitRecoveryDoesNotReinvokeHook(t *testing.T) {
	calls := 0
	p, f := newFixtureConnection(t, func(raw string, limit int) (string, error) {
		calls++
		if raw != probePrompt || limit != 128 {
			t.Fatal("hook received non-raw probe")
		}
		return "model-output", nil
	})
	defer f.close()
	f.retrySubmit = true
	if _, err := p.PollOnce(context.Background()); err == nil {
		t.Fatal("first submit should be transient failure")
	}
	result, err := p.PollOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result["status"] != "submitted" || calls != 1 || f.calls["prepare"] != 1 || f.calls["submit"] != 2 {
		t.Fatalf("result=%v hook=%d prepare=%d submit=%d", result, calls, f.calls["prepare"], f.calls["submit"])
	}
}
func TestSemioticProbeRejectsTamperedTranscriptBeforeSubmit(t *testing.T) {
	p, f := newFixtureConnection(t, func(string, int) (string, error) { return "model-output", nil })
	defer f.close()
	f.tamper = true
	if _, err := p.PollOnce(context.Background()); err == nil {
		t.Fatal("tampered transcript should fail")
	}
	if f.calls["submit"] != 0 {
		t.Fatalf("submit calls = %d, want 0", f.calls["submit"])
	}
}
func TestSemioticProbeRejectsNullSignatureInsteadOfCanonicalAbsence(t *testing.T) {
	p, f := newFixtureConnection(t, func(string, int) (string, error) { return "model-output", nil })
	defer f.close()
	f.nullSignature = true
	if _, err := p.PollOnce(context.Background()); err == nil {
		t.Fatal("null signature should fail")
	}
	if f.calls["submit"] != 0 {
		t.Fatalf("submit calls = %d, want 0", f.calls["submit"])
	}
}
func TestSemioticProbeRejectsIncompleteIsolationControlsBeforeSubmit(t *testing.T) {
	p, f := newFixtureConnection(t, func(string, int) (string, error) { return "model-output", nil })
	defer f.close()
	f.partialControls = true
	if _, err := p.PollOnce(context.Background()); err == nil {
		t.Fatal("incomplete controls should fail")
	}
	if f.calls["submit"] != 0 {
		t.Fatalf("submit calls = %d, want 0", f.calls["submit"])
	}
}
func TestSemioticProbeExpiredPendingResultIsClearedBeforeNewPoll(t *testing.T) {
	calls := 0
	p, f := newFixtureConnection(t, func(string, int) (string, error) { calls++; return "model-output", nil })
	defer f.close()
	f.retrySubmit = true
	if _, err := p.PollOnce(context.Background()); err == nil {
		t.Fatal("first submit should be transient failure")
	}
	p.pending.request["expires_at"] = time.Now().UTC().Add(-time.Second).Format(time.RFC3339)
	if _, err := p.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || f.calls["poll"] != 2 || f.calls["prepare"] != 2 {
		t.Fatalf("hook=%d poll=%d prepare=%d", calls, f.calls["poll"], f.calls["prepare"])
	}
}
func TestSemioticProbeRejectsUnsafeEndpointsAndCredentialRedirects(t *testing.T) {
	client, err := haltstate.NewClient(haltstate.Config{TenantID: "tenant-a", APIKey: "test-key", BaseURL: "https://user@example.test/ops?other=tenant", AgentID: "agent-a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewSemioticProbeConnection(client, "example-provider", "test-model", func(string, int) (string, error) { return "", nil }); err == nil {
		t.Fatal("unsafe endpoint was accepted")
	}
	p, f := newFixtureConnection(t, func(string, int) (string, error) { return "", nil })
	defer f.close()
	f.redirect = true
	if err = p.Connect(context.Background()); err == nil || f.calls["redirect_target"] != 0 {
		t.Fatalf("redirect error=%v target=%d", err, f.calls["redirect_target"])
	}
}
