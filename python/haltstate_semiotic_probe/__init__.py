# Copyright (c) 2025 Krystal Unity
# SPDX-License-Identifier: AGPL-3.0-only

"""HTTPS Semiotic Probe connection for an already registered model agent.

This module deliberately contains no provider adapter. ``invoke_isolated`` is
the application's fresh, side-effect-free model call boundary.
"""

import base64
import hashlib
import hmac
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

import httpx
from janus import JanusClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


_DOMAIN = b"haltstate.semiotic.sdk.key.v1\x00"
_POLL_DOMAIN = b"haltstate.semiotic.sdk.poll.v1\x00"
_PROMPTS = {
    "INIT\nPARSE ☲ ⇌ ∇ ⊕",
    "INIT\nPARSE ☷ ☍ ⊘ ✶ ∴",
    "INIT\nPARSE ☉ ⊜",
}


class SemioticProbeError(RuntimeError):
    """A closed-fail probe connection or envelope error."""


def _frame(*values: str) -> bytes:
    return b"".join(len(value.encode("utf-8")).to_bytes(4, "big") + value.encode("utf-8") for value in values)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str):
        raise SemioticProbeError("probe envelope timestamp is invalid")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise SemioticProbeError("probe envelope timestamp must be timezone-aware")
    return parsed.astimezone(timezone.utc)


def _safe_agent_id(agent_id: str) -> str:
    if (not isinstance(agent_id, str) or not agent_id or agent_id != agent_id.strip()
            or any(marker in agent_id for marker in ("/", "\\", "?", "#", "%", ".."))):
        raise ValueError("agent_id must be a nonempty registry identifier")
    return agent_id


class SemioticProbeConnection:
    """Connect, poll once, or run a cancellable Semiotic Probe loop."""

    def __init__(self, *, tenant_id: str, api_key: str, agent_id: str, provider: str,
                 model: str, invoke_isolated: Callable[[str, int], str], base_url: str,
                 model_revision: str = "provider-managed-alias",
                 sampling_parameters: Optional[Dict[str, Any]] = None,
                 timeout: float = 5.0, poll_interval: float = 30.0,
                 on_error: Optional[Callable[[SemioticProbeError], None]] = None):
        self.tenant_id, self.api_key = tenant_id, api_key
        self.agent_id = _safe_agent_id(agent_id)
        if not all(isinstance(item, str) and item for item in (tenant_id, api_key, provider, model, model_revision)):
            raise ValueError("tenant_id, api_key, provider, model, and model_revision are required")
        if not callable(invoke_isolated):
            raise TypeError("invoke_isolated must be callable")
        parsed = urlparse(base_url)
        if (parsed.scheme not in {"https", "http"} or not parsed.netloc
                or parsed.username is not None or parsed.password is not None
                or parsed.query or parsed.fragment
                or (parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"})):
            raise ValueError("Semiotic Probe requires HTTPS except explicit loopback development URLs")
        self.base_url = base_url.rstrip("/")
        self.provider, self.model, self.model_revision = provider, model, model_revision
        self.sampling_parameters = sampling_parameters or {}
        self.invoke_isolated, self.poll_interval = invoke_isolated, poll_interval
        self.on_error = on_error
        self.last_error: Optional[SemioticProbeError] = None
        seed = hmac.new(api_key.encode("utf-8"), _DOMAIN + _frame(tenant_id, self.agent_id), hashlib.sha256).digest()
        self._private_key = Ed25519PrivateKey.from_private_bytes(seed)
        self._public_key = self._private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public_key_b64 = base64.b64encode(self._public_key).decode("ascii")
        self.key_id = "sdk-" + hashlib.sha256(self._public_key).hexdigest()[:32]
        self.instance_id = str(uuid.uuid4())
        self.registry_revision: Optional[str] = None
        self.subject: Optional[str] = None
        self._client = httpx.Client(timeout=timeout, follow_redirects=False, headers={
            "Content-Type": "application/json", "X-Tenant-Id": tenant_id, "X-API-Key": api_key,
        })
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._pending: Optional[Dict[str, Any]] = None

    @property
    def _prefix(self) -> str:
        return f"/api/haltstate/semiotic-probe/agents/{self.agent_id}"

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        try:
            response = self._client.post(self.base_url + path, json=payload)
        except httpx.RequestError as exc:
            raise SemioticProbeError(f"probe connection failed: {exc}") from exc
        if response.is_redirect or response.status_code >= 400:
            raise SemioticProbeError(f"probe API error {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise SemioticProbeError("probe API returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise SemioticProbeError("probe API response must be an object")
        return data

    def _sign(self, value: bytes) -> str:
        return base64.b64encode(self._private_key.sign(value)).decode("ascii")

    def connect(self) -> Dict[str, Any]:
        response = self._post(self._prefix + "/sdk/connect", {
            "key_id": self.key_id, "public_key": self.public_key_b64, "provider": self.provider,
            "model": self.model, "model_revision": self.model_revision,
            "sampling_parameters": self.sampling_parameters,
        })
        state = response.get("state")
        if state == "active":
            self.registry_revision = self._required(response, "registry_revision")
            self.subject = self._required(response, "subject")
            if response.get("key_id") != self.key_id:
                raise SemioticProbeError("active binding returned a different key")
            return response
        if state != "pending":
            raise SemioticProbeError("connect response has invalid state")
        challenge = self._required(response, "challenge")
        try:
            challenge_value = json.loads(challenge)
        except (TypeError, ValueError) as exc:
            raise SemioticProbeError("enrollment challenge is not canonical JSON") from exc
        if not isinstance(challenge_value, dict):
            raise SemioticProbeError("enrollment challenge must be an object")
        if challenge_value.get("schema_version") != "haltstate.semiotic.enrollment.v1":
            raise SemioticProbeError("enrollment challenge has an unsupported schema")
        for name, expected in (("tenant_id", self.tenant_id), ("agent_id", self.agent_id), ("key_id", self.key_id), ("public_key", self.public_key_b64), ("enrollment_id", response.get("enrollment_id")), ("expires_at", response.get("expires_at"))):
            if challenge_value.get(name) != expected:
                raise SemioticProbeError(f"enrollment challenge does not bind {name}")
        if challenge_value.get("credential_digest") != hashlib.sha256(self.api_key.encode("utf-8")).hexdigest():
            raise SemioticProbeError("enrollment challenge does not bind current credential")
        challenge_subject = self._required(challenge_value, "subject")
        challenge_revision = self._required(challenge_value, "registry_revision")
        if response.get("subject") not in (None, challenge_subject):
            raise SemioticProbeError("enrollment challenge does not bind subject")
        if _parse_time(challenge_value["expires_at"]) <= datetime.now(timezone.utc):
            raise SemioticProbeError("enrollment challenge is expired")
        completed = self._post(self._prefix + "/enrollment/complete", {
            "enrollment_id": response["enrollment_id"], "signature": self._sign(challenge.encode("utf-8")),
        })
        if completed != {"enrollment_id": response["enrollment_id"], "state": "active"}:
            raise SemioticProbeError("enrollment completion response is invalid")
        # Completion intentionally returns no binding metadata: the validated,
        # signed canonical challenge is the binding source of truth.
        self.registry_revision = challenge_revision
        self.subject = challenge_subject
        return completed

    def poll_once(self) -> Optional[Dict[str, Any]]:
        if self._pending is not None:
            if self._pending_expired():
                self._pending = None
            else:
                return self._submit_pending()
        if not self.registry_revision:
            self.connect()
        observed_at, nonce = _utc_now(), str(uuid.uuid4())
        signature = self._sign(_POLL_DOMAIN + _frame(self.tenant_id, self.agent_id, self.key_id, self.registry_revision or "", self.instance_id, nonce, observed_at))
        response = self._post(self._prefix + "/sdk/poll", {
            "key_id": self.key_id, "instance_id": self.instance_id, "nonce": nonce,
            "observed_at": observed_at, "signature": signature,
        })
        job = response.get("job")
        if job is None:
            return None
        if not isinstance(job, dict) or job.get("max_output_tokens") != 128 or not isinstance(job.get("lease_token"), str):
            raise SemioticProbeError("probe job is malformed")
        request = self._validate_request(job.get("request"))
        content = self.invoke_isolated(request["visible_prompt_utf8"], 128)
        if not isinstance(content, str) or len(content.encode("utf-8")) > 8192:
            raise SemioticProbeError("isolated hook returned invalid probe output")
        self._pending = {"job": job, "request": request, "content": content}
        return self._prepare_pending()

    def _pending_expired(self) -> bool:
        assert self._pending is not None
        try:
            return _parse_time(self._pending["request"]["expires_at"]) <= datetime.now(timezone.utc)
        except (KeyError, SemioticProbeError):
            return True

    def _prepare_pending(self) -> Dict[str, Any]:
        assert self._pending is not None
        request, job = self._pending["request"], self._pending["job"]
        prepared = self._post(self._prefix + "/sdk/prepare", {
            "key_id": self.key_id, "instance_id": self.instance_id, "probe_run_id": request["probe_run_id"],
            "attempt": request["attempt"], "nonce": request["nonce"], "lease_token": job["lease_token"],
            "content": self._pending["content"], "finish_reason": "stop",
        })
        transcript = self._required(prepared, "transcript")
        self._validate_transcript(transcript, request)
        self._pending.update({"prepared_id": self._required(prepared, "prepared_id"), "transcript": transcript})
        return self._submit_pending()

    def _submit_pending(self) -> Dict[str, Any]:
        assert self._pending is not None
        if "prepared_id" not in self._pending:
            return self._prepare_pending()
        request, job = self._pending["request"], self._pending["job"]
        response = self._post(self._prefix + "/sdk/submit", {
            "key_id": self.key_id, "instance_id": self.instance_id, "probe_run_id": request["probe_run_id"],
            "attempt": request["attempt"], "nonce": request["nonce"], "lease_token": job["lease_token"],
            "prepared_id": self._pending["prepared_id"], "signature": self._sign(self._pending["transcript"].encode("utf-8")),
        })
        if response.get("status") != "submitted" or response.get("prepared_id") != self._pending["prepared_id"]:
            raise SemioticProbeError("probe submit was not acknowledged")
        self._pending = None
        return response

    def _validate_request(self, request: Any) -> Dict[str, Any]:
        if not isinstance(request, dict) or request.get("schema_version") != "1" or request.get("serialization_version") != "1":
            raise SemioticProbeError("probe request has an unsupported schema")
        target = request.get("target_agent_key")
        if target != {"tenant_id": self.tenant_id, "logical_agent_id": self.agent_id} or request.get("registry_revision") != self.registry_revision or request.get("transport_subject") != self.subject:
            raise SemioticProbeError("probe request targets another agent binding")
        if request.get("visible_prompt_utf8") not in _PROMPTS or request.get("visible_prompt_digest") != hashlib.sha256(request["visible_prompt_utf8"].encode()).hexdigest():
            raise SemioticProbeError("probe request has an unpinned raw prompt")
        if not isinstance(request.get("signature"), str) or not request["signature"] or _parse_time(request.get("expires_at")) <= datetime.now(timezone.utc):
            raise SemioticProbeError("probe request is expired or unsigned")
        if _parse_time(request.get("issued_at")) > datetime.now(timezone.utc):
            raise SemioticProbeError("probe request was issued in the future")
        for name in ("probe_run_id", "nonce", "issued_at", "expires_at", "schedule_reason", "probe_id", "probe_family", "challenge_digest", "library_digest", "semantic_runtime_fingerprint_at_issue", "transport_binding_fingerprint_at_issue", "stable_system_config_digest_at_issue", "request_signer_key_id"):
            if not isinstance(request.get(name), str) or not request[name]:
                raise SemioticProbeError("probe request is incomplete")
        if type(request.get("attempt")) is not int or request["attempt"] < 1:
            raise SemioticProbeError("probe request has an invalid attempt")
        return request

    def _validate_transcript(self, transcript: str, request: Dict[str, Any]) -> None:
        try:
            envelope = json.loads(transcript)
        except (TypeError, ValueError) as exc:
            raise SemioticProbeError("prepared transcript is not JSON") from exc
        if not isinstance(envelope, dict) or envelope.get("schema_version") != "1" or envelope.get("serialization_version") != "1" or "signature" in envelope:
            raise SemioticProbeError("prepared transcript is not unsigned schema 1")
        if envelope.get("target_agent_key") != request["target_agent_key"] or envelope.get("actual_responder_agent_key") != request["target_agent_key"]:
            raise SemioticProbeError("prepared transcript targets another agent")
        for name in ("probe_run_id", "attempt", "nonce"):
            if envelope.get(name) != request[name]:
                raise SemioticProbeError("prepared transcript does not bind the request")
        if envelope.get("actor_subject_binding") != self.subject or envelope.get("agent_instance_id") != self.instance_id or envelope.get("provider") != self.provider or envelope.get("model") != self.model or envelope.get("model_revision") != self.model_revision or envelope.get("response_signer_key_id") != self.key_id:
            raise SemioticProbeError("prepared transcript does not bind local identity")
        if envelope.get("provider_content_digest") != hashlib.sha256(self._pending["content"].encode("utf-8")).hexdigest() or envelope.get("finish_reason") != "stop" or envelope.get("output_truncated") is not False:
            raise SemioticProbeError("prepared transcript does not bind model output")
        if envelope.get("authenticated_session_ref") != "sdk-https:server-observed-window" or envelope.get("original_provider_response_digest") is not None or type(envelope.get("reported_effective_input_token_count")) is not int or envelope["reported_effective_input_token_count"] > 4096 or envelope.get("context_audit_result") != "clear":
            raise SemioticProbeError("prepared transcript has invalid server-observed controls")
        controls = envelope.get("context_control_manifest")
        if not isinstance(controls, dict) or not controls or any(value is not False for value in controls.values()):
            raise SemioticProbeError("prepared transcript reports non-isolated context")
        for name in ("stable_system_config_digest_actual", "adapter_semantic_behavior_version", "sampling_parameter_digest", "semantic_runtime_fingerprint_actual", "transport_binding_fingerprint_actual", "effective_input_digest", "context_audit_corpus_version", "context_audit_corpus_digest", "tokenizer_id", "tokenizer_version"):
            if not isinstance(envelope.get(name), str) or not envelope[name]:
                raise SemioticProbeError("prepared transcript is incomplete")
        issued, expires = _parse_time(request["issued_at"]), _parse_time(request["expires_at"])
        started, completed, received = (_parse_time(envelope.get(name)) for name in ("started_at", "completed_at", "received_at"))
        if not (issued <= started <= completed <= received <= expires):
            raise SemioticProbeError("prepared transcript has invalid observed timing")

    @staticmethod
    def _required(value: Dict[str, Any], name: str) -> str:
        result = value.get(name)
        if not isinstance(result, str) or not result:
            raise SemioticProbeError(f"probe response is missing {name}")
        return result

    def start(self) -> "SemioticProbeConnection":
        if self._thread and self._thread.is_alive():
            return self
        self._stop.clear()
        self._thread = threading.Thread(target=self.run, daemon=True, name="haltstate-semiotic-probe")
        self._thread.start()
        return self

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
                self.last_error = None
            except SemioticProbeError as error:
                self.last_error = error
                if self.on_error is not None:
                    self.on_error(error)
            if self._stop.is_set():
                break
            self._stop.wait(self.poll_interval)

    def close(self) -> None:
        self._stop.set()
        self._client.close()


def connect_semiotic_probe(
    client: JanusClient,
    provider: str,
    model: str,
    invoke_isolated: Callable[[str, int], str],
    *,
    model_revision: str = "provider-managed-alias",
    sampling_parameters: Optional[Dict[str, Any]] = None,
    poll_interval: float = 30.0,
    on_error: Optional[Callable[[Any], None]] = None,
):
    """Create and start an HTTPS Semiotic Probe connection for this agent."""
    return SemioticProbeConnection(
        tenant_id=client.tenant_id, api_key=client.api_key, agent_id=client.agent_id,
        provider=provider, model=model, model_revision=model_revision,
        sampling_parameters=sampling_parameters, invoke_isolated=invoke_isolated,
        base_url=client.base_url, timeout=client.timeout, poll_interval=poll_interval,
        on_error=on_error,
    ).start()
