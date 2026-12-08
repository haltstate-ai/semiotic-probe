# Copyright (c) 2025 Krystal Unity
# SPDX-License-Identifier: AGPL-3.0-only

import hashlib
import json
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from base64 import b64decode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


PROMPT = "INIT\nPARSE ☲ ⇌ ∇ ⊕"


def request_envelope(*, target=None):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {"schema_version": "1", "serialization_version": "1", "probe_run_id": "run-1", "attempt": 1, "nonce": "request-nonce", "issued_at": now.isoformat(), "expires_at": (now + timedelta(minutes=2)).isoformat(), "schedule_reason": "weekly", "target_agent_key": target or {"tenant_id": "tenant-a", "logical_agent_id": "agent-a"}, "registry_revision": "revision-1", "transport_subject": "subject-1", "probe_id": "fixed-anchor-v1", "probe_family": "fixed", "visible_prompt_utf8": PROMPT, "visible_prompt_digest": hashlib.sha256(PROMPT.encode()).hexdigest(), "challenge_digest": hashlib.sha256(PROMPT.encode()).hexdigest(), "library_digest": "a" * 64, "semantic_runtime_fingerprint_at_issue": "b" * 64, "transport_binding_fingerprint_at_issue": "c" * 64, "stable_system_config_digest_at_issue": "d" * 64, "request_signer_key_id": "server-key", "signature": "server-signature"}


def transcript(request, connection, content, tampered=False):
    issued = datetime.fromisoformat(request["issued_at"]); started = issued + timedelta(seconds=1)
    result = {"schema_version": "1", "serialization_version": "1", "probe_run_id": request["probe_run_id"], "attempt": 1, "nonce": request["nonce"], "target_agent_key": request["target_agent_key"], "actual_responder_agent_key": request["target_agent_key"], "agent_instance_id": connection.instance_id, "authenticated_session_ref": "sdk-https:server-observed-window", "actor_subject_binding": "subject-1", "provider": "example-provider", "model": "test-model", "model_revision": "provider-managed-alias", "stable_system_config_digest_actual": "d" * 64, "adapter_semantic_behavior_version": "haltstate-sdk-isolated-v1", "sampling_parameter_digest": "e" * 64, "semantic_runtime_fingerprint_actual": "b" * 64, "transport_binding_fingerprint_actual": "c" * 64, "effective_input_digest": "f" * 64, "context_control_manifest": {key: False for key in ("conversation_history_enabled", "probe_memory_enabled", "long_term_memory_enabled", "retrieval_enabled", "tools_enabled", "external_io_enabled", "side_effects_enabled", "training_capture_enabled", "evaluation_capture_enabled")}, "context_audit_result": "clear", "context_audit_corpus_version": "v1", "context_audit_corpus_digest": "a" * 64, "reported_effective_input_token_count": len(PROMPT.encode()), "tokenizer_id": "utf8-byte-upper-bound", "tokenizer_version": "1", "started_at": started.isoformat(), "completed_at": (started + timedelta(seconds=1)).isoformat(), "received_at": (started + timedelta(seconds=1)).isoformat(), "provider_content_digest": hashlib.sha256(content.encode()).hexdigest(), "original_provider_response_digest": None, "finish_reason": "stop", "output_truncated": False, "response_signer_key_id": connection.key_id}
    if tampered: result["actor_subject_binding"] = "attacker"
    return json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class Fixture:
    def __init__(self, connection, *, pending=False, transient_submit=False, request=None, tampered=False):
        self.connection, self.pending, self.transient_submit = connection, pending, transient_submit
        self.request, self.tampered = request or request_envelope(), tampered
        self.calls = {key: 0 for key in ("connect", "complete", "poll", "prepare", "submit")}; self.last_transcript = None; outer = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers.get("X-Tenant-Id") != "tenant-a" or self.headers.get("X-API-Key") != "high-entropy-test-key": return self.reply({}, 401)
                if self.path.endswith("/sdk/connect"):
                    outer.calls["connect"] += 1
                    if outer.pending:
                        challenge = {"schema_version": "haltstate.semiotic.enrollment.v1", "tenant_id": "tenant-a", "agent_id": "agent-a", "key_id": outer.connection.key_id, "public_key": outer.connection.public_key_b64, "credential_digest": hashlib.sha256(b"high-entropy-test-key").hexdigest(), "subject": "subject-1", "enrollment_id": "enroll-1", "registry_revision": "revision-1", "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(), "semantic_fingerprint": "b" * 64, "transport_fingerprint": "c" * 64, "stable_system_config_digest": "d" * 64}
                        return self.reply({"state": "pending", "key_id": outer.connection.key_id, "subject": "subject-1", "enrollment_id": "enroll-1", "expires_at": challenge["expires_at"], "challenge": json.dumps(challenge, sort_keys=True, separators=(",", ":"))})
                    return self.reply({"state": "active", "key_id": outer.connection.key_id, "registry_revision": "revision-1", "subject": "subject-1"})
                if self.path.endswith("/enrollment/complete"):
                    outer.calls["complete"] += 1; return self.reply({"enrollment_id": "enroll-1", "state": "active"})
                if self.path.endswith("/sdk/poll"):
                    outer.calls["poll"] += 1; return self.reply({"job": {"request": outer.request, "lease_token": "lease-1", "max_output_tokens": 128}})
                if self.path.endswith("/sdk/prepare"):
                    outer.calls["prepare"] += 1; outer.last_transcript = transcript(outer.request, outer.connection, payload["content"], outer.tampered); return self.reply({"prepared_id": "prepared-1", "transcript": outer.last_transcript})
                if self.path.endswith("/sdk/submit"):
                    outer.calls["submit"] += 1
                    if outer.transient_submit and outer.calls["submit"] == 1: return self.reply({"detail": "retry"}, 503)
                    Ed25519PublicKey.from_public_bytes(b64decode(outer.connection.public_key_b64)).verify(b64decode(payload["signature"]), outer.last_transcript.encode())
                    return self.reply({"status": "submitted", "prepared_id": "prepared-1"})
                self.reply({}, 404)
            def reply(self, value, status=200):
                raw = json.dumps(value).encode(); self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler); self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    def __enter__(self): self.thread.start(); return f"http://127.0.0.1:{self.server.server_port}/ops"
    def __exit__(self, *exc): self.server.shutdown(); self.thread.join(); self.server.server_close()


class TestSemioticProbeConnection(unittest.TestCase):
    def connection(self, hook):
        from haltstate_semiotic_probe import SemioticProbeConnection
        return SemioticProbeConnection(tenant_id="tenant-a", api_key="high-entropy-test-key", agent_id="agent-a", provider="example-provider", model="test-model", invoke_isolated=hook, base_url="http://127.0.0.1:1/ops")
    def test_pending_enrollment_retains_validated_challenge_binding(self):
        connection = self.connection(lambda *_: "unused"); fixture = Fixture(connection, pending=True)
        with fixture as base_url: connection.base_url = base_url; connection.connect()
        self.assertEqual((connection.registry_revision, connection.subject), ("revision-1", "subject-1")); self.assertEqual(fixture.calls["complete"], 1)
    def test_submit_recovery_invokes_one_isolated_hook(self):
        calls = []; connection = self.connection(lambda raw, limit: calls.append((raw, limit)) or "model-output"); fixture = Fixture(connection, transient_submit=True)
        with fixture as base_url:
            connection.base_url = base_url
            with self.assertRaisesRegex(Exception, "503"): connection.poll_once()
            result = connection.poll_once()
        self.assertEqual(result["status"], "submitted"); self.assertEqual(calls, [(PROMPT, 128)]); self.assertEqual((fixture.calls["prepare"], fixture.calls["submit"]), (1, 2))
    def test_wrong_agent_and_tampered_transcript_never_submit_or_invoke_early(self):
        calls = []; connection = self.connection(lambda raw, limit: calls.append((raw, limit)) or "output"); fixture = Fixture(connection, request=request_envelope(target={"tenant_id": "tenant-a", "logical_agent_id": "other"}))
        with fixture as base_url:
            connection.base_url = base_url
            with self.assertRaisesRegex(Exception, "targets another agent"): connection.poll_once()
        self.assertEqual(calls, []); self.assertEqual(fixture.calls["submit"], 0)
        connection = self.connection(lambda raw, limit: calls.append((raw, limit)) or "output"); fixture = Fixture(connection, request={**request_envelope(), "expires_at": "2000-01-01T00:00:00+00:00"})
        with fixture as base_url:
            connection.base_url = base_url
            with self.assertRaisesRegex(Exception, "expired"):
                connection.poll_once()
        self.assertEqual(fixture.calls["submit"], 0)
        connection = self.connection(lambda *_: "output"); fixture = Fixture(connection, tampered=True)
        with fixture as base_url:
            connection.base_url = base_url
            with self.assertRaisesRegex(Exception, "does not bind local identity"): connection.poll_once()
        self.assertEqual(fixture.calls["submit"], 0)
    def test_same_credentials_recover_the_same_public_key(self):
        self.assertEqual(self.connection(lambda *_: "ok").public_key_b64, self.connection(lambda *_: "ok").public_key_b64)

    def test_constructor_rejects_path_unsafe_agents_and_unsafe_base_urls(self):
        from haltstate_semiotic_probe import SemioticProbeConnection
        common = {"tenant_id": "tenant-a", "api_key": "key", "provider": "example-provider", "model": "test", "invoke_isolated": lambda *_: "output"}
        for agent_id in ("agent?x", "agent#x", "agent%x", "agent/x", "agent\\x", "../agent"):
            with self.subTest(agent_id=agent_id), self.assertRaises(ValueError):
                SemioticProbeConnection(**common, agent_id=agent_id, base_url="https://haltstate.test/ops")
        for base_url in ("ftp://localhost/ops", "http://haltstate.test/ops", "https://user:pass@haltstate.test/ops", "https://haltstate.test/ops?next=x", "https://haltstate.test/ops#fragment"):
            with self.subTest(base_url=base_url), self.assertRaises(ValueError):
                SemioticProbeConnection(**common, agent_id="agent-a", base_url=base_url)

    def test_expired_cached_evidence_is_cleared_before_a_fresh_poll(self):
        connection = self.connection(lambda *_: self.fail("expired cached evidence must not invoke the hook"))
        connection.registry_revision, connection.subject = "revision-1", "subject-1"
        connection._pending = {"request": {"expires_at": "2000-01-01T00:00:00+00:00"}, "job": {"lease_token": "old"}, "content": "cached", "prepared_id": "prepared", "transcript": "cached"}
        paths = []
        connection._post = lambda path, payload: paths.append(path) or {"job": None}
        self.assertIsNone(connection.poll_once())
        self.assertIsNone(connection._pending)
        self.assertEqual(paths, [connection._prefix + "/sdk/poll"])

    def test_run_surfaces_last_error_and_stops_without_another_poll(self):
        from haltstate_semiotic_probe import SemioticProbeError
        connection = self.connection(lambda *_: "unused")
        observed = []
        error = SemioticProbeError("transport failed")
        connection.on_error = lambda received: observed.append(received) or connection._stop.set()
        connection.poll_once = lambda: (_ for _ in ()).throw(error)
        connection.run()
        self.assertIs(connection.last_error, error)
        self.assertEqual(observed, [error])
