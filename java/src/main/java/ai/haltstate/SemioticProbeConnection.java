// Copyright (c) 2025 Krystal Unity
// SPDX-License-Identifier: AGPL-3.0-only

package ai.haltstate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** HTTPS Semiotic Probe connection. The supplied hook is the application's isolated model boundary. */
public final class SemioticProbeConnection implements AutoCloseable {
    @FunctionalInterface public interface IsolatedProbeHook { String invoke(String rawPrompt, int maxOutputTokens) throws Exception; }
    private static final String KEY_DOMAIN = "haltstate.semiotic.sdk.key.v1\0";
    private static final String POLL_DOMAIN = "haltstate.semiotic.sdk.poll.v1\0";
    private static final Set<String> PROMPTS = Set.of("INIT\nPARSE ☲ ⇌ ∇ ⊕", "INIT\nPARSE ☷ ☍ ⊘ ✶ ∴", "INIT\nPARSE ☉ ⊜");
    private static final Set<String> CONTROL_FIELDS = Set.of("conversation_history_enabled", "probe_memory_enabled", "long_term_memory_enabled", "retrieval_enabled", "tools_enabled", "external_io_enabled", "side_effects_enabled", "training_capture_enabled", "evaluation_capture_enabled");

    private static final class Pending {
        final JsonNode job, request; final String content; String preparedId, transcript;
        Pending(JsonNode job, JsonNode request, String content) { this.job = job; this.request = request; this.content = content; }
    }

    private final HaltStateConfig config;
    private final String provider, model, modelRevision, publicKey, keyId, instanceId = UUID.randomUUID().toString();
    private final byte[] seed;
    private final IsolatedProbeHook hook;
    private final HttpClient http;
    private final ObjectMapper mapper = new ObjectMapper();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicBoolean started = new AtomicBoolean();
    private volatile String revision, subject;
    private volatile Exception lastError;
    private Pending pending;

    public SemioticProbeConnection(HaltStateConfig config, String provider, String model, IsolatedProbeHook hook) {
        if (config == null || !safeAgent(config.getAgentId()) || blank(provider) || blank(model) || hook == null) throw new IllegalArgumentException("valid credentials, safe agent, model metadata, and isolated hook are required");
        URI endpoint = URI.create(config.getBaseUrl());
        String host = endpoint.getHost();
        if (host == null || endpoint.getUserInfo() != null || endpoint.getQuery() != null || endpoint.getFragment() != null || (!"https".equals(endpoint.getScheme()) && !Set.of("localhost", "127.0.0.1", "::1").contains(host))) throw new IllegalArgumentException("Semiotic Probe requires an HTTPS endpoint or explicit loopback URL without userinfo, query, or fragment");
        this.config = config; this.provider = provider; this.model = model; this.modelRevision = "provider-managed-alias"; this.hook = hook;
        this.http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(config.getTimeout()).build();
        try {
            this.seed = hmac(config.getApiKey().getBytes(StandardCharsets.UTF_8), bytes(KEY_DOMAIN, frame(config.getTenantId(), config.getAgentId())));
            byte[] raw = ed25519PublicKeyForSeed(seed);
            this.publicKey = Base64.getEncoder().encodeToString(raw);
            this.keyId = "sdk-" + hex(MessageDigest.getInstance("SHA-256").digest(raw)).substring(0, 32);
        } catch (Exception error) { throw new IllegalStateException("cannot derive Semiotic Probe identity", error); }
    }

    /** Create and start a connection using the SDK client configuration. */
    public static SemioticProbeConnection connectSemioticProbe(
            HaltStateClient client, String provider, String model, IsolatedProbeHook hook) {
        SemioticProbeConnection connection = new SemioticProbeConnection(client.getConfig(), provider, model, hook);
        connection.start();
        return connection;
    }

    private static boolean blank(String value) { return value == null || value.isBlank(); }
    private static boolean safeAgent(String value) { if (blank(value) || !value.equals(value.trim())) return false; for (char ch : value.toCharArray()) if (!(Character.isLetterOrDigit(ch) || ch == '-' || ch == '_' || ch == '.' || ch == ':')) return false; return true; }
    private static byte[] bytes(String head, byte[] tail) { byte[] first = head.getBytes(StandardCharsets.UTF_8); byte[] result = new byte[first.length + tail.length]; System.arraycopy(first, 0, result, 0, first.length); System.arraycopy(tail, 0, result, first.length, tail.length); return result; }
    private static byte[] frame(String... values) { int size = 0; for (String value : values) size += 4 + value.getBytes(StandardCharsets.UTF_8).length; ByteBuffer out = ByteBuffer.allocate(size); for (String value : values) { byte[] raw = value.getBytes(StandardCharsets.UTF_8); out.putInt(raw.length); out.put(raw); } return out.array(); }
    private static byte[] hmac(byte[] key, byte[] value) throws Exception { Mac mac = Mac.getInstance("HmacSHA256"); mac.init(new SecretKeySpec(key, "HmacSHA256")); return mac.doFinal(value); }
    private static String hex(byte[] value) { StringBuilder result = new StringBuilder(); for (byte current : value) result.append(String.format("%02x", current)); return result.toString(); }
    static byte[] ed25519PublicKeyForSeed(byte[] seed) { return new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded(); }
    static byte[] ed25519SignForSeed(byte[] seed, byte[] message) { Ed25519Signer signer = new Ed25519Signer(); signer.init(true, new Ed25519PrivateKeyParameters(seed, 0)); signer.update(message, 0, message.length); return signer.generateSignature(); }
    private String prefix() { return "/api/haltstate/semiotic-probe/agents/" + config.getAgentId(); }
    private String signature(byte[] value) { return Base64.getEncoder().encodeToString(ed25519SignForSeed(seed, value)); }
    private Instant parseTime(JsonNode value) { if (value == null || !value.isTextual()) throw new IllegalStateException("probe envelope timestamp is invalid"); try { return Instant.parse(value.asText().replace("+00:00", "Z")); } catch (RuntimeException error) { throw new IllegalStateException("probe envelope timestamp is invalid", error); } }
    private static String required(JsonNode value, String name) { if (value == null || !value.path(name).isTextual() || value.path(name).asText().isEmpty()) throw new IllegalStateException("probe response is missing " + name); return value.path(name).asText(); }

    private JsonNode post(String path, JsonNode body) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(config.getBaseUrl().replaceAll("/$", "") + path)).timeout(config.getTimeout()).header("Content-Type", "application/json").header("X-Tenant-Id", config.getTenantId()).header("X-API-Key", config.getApiKey()).POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body))).build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) throw new IllegalStateException("probe API error " + response.statusCode());
        JsonNode result = mapper.readTree(response.body()); if (result == null || !result.isObject()) throw new IllegalStateException("probe API returned invalid JSON"); return result;
    }

    /** Resume an exact active binding or complete the canonical pending enrollment. */
    public synchronized void connect() throws Exception {
        ObjectNode body = mapper.createObjectNode(); body.put("key_id", keyId); body.put("public_key", publicKey); body.put("provider", provider); body.put("model", model); body.put("model_revision", modelRevision); body.set("sampling_parameters", mapper.createObjectNode());
        JsonNode result = post(prefix() + "/sdk/connect", body);
        if ("active".equals(result.path("state").asText())) { if (!keyId.equals(required(result, "key_id"))) throw new IllegalStateException("active binding returned a different key"); revision = required(result, "registry_revision"); subject = required(result, "subject"); return; }
        if (!"pending".equals(result.path("state").asText())) throw new IllegalStateException("connect response has invalid state");
        String challenge = required(result, "challenge"); JsonNode value; try { value = mapper.readTree(challenge); } catch (Exception error) { throw new IllegalStateException("enrollment challenge is not canonical JSON", error); }
        if (value == null || !value.isObject()) throw new IllegalStateException("enrollment challenge must be an object");
        String responseSubject = required(result, "subject"), enrollmentId = required(result, "enrollment_id"), expiresAt = required(result, "expires_at");
        for (String[] check : new String[][]{{"tenant_id", config.getTenantId()}, {"agent_id", config.getAgentId()}, {"key_id", keyId}, {"public_key", publicKey}, {"subject", responseSubject}, {"enrollment_id", enrollmentId}, {"expires_at", expiresAt}}) if (!check[1].equals(required(value, check[0]))) throw new IllegalStateException("enrollment challenge does not bind " + check[0]);
        if (!keyId.equals(required(result, "key_id")) || !sha256(config.getApiKey()).equals(required(value, "credential_digest"))) throw new IllegalStateException("enrollment challenge does not bind current credential");
        String challengeRevision = required(value, "registry_revision"); if (!parseTime(value.path("expires_at")).isAfter(Instant.now())) throw new IllegalStateException("enrollment challenge is expired");
        ObjectNode completion = mapper.createObjectNode(); completion.put("enrollment_id", enrollmentId); completion.put("signature", signature(challenge.getBytes(StandardCharsets.UTF_8)));
        JsonNode completed = post(prefix() + "/enrollment/complete", completion);
        if (!"active".equals(completed.path("state").asText()) || !enrollmentId.equals(required(completed, "enrollment_id"))) throw new IllegalStateException("enrollment completion was not acknowledged");
        revision = challengeRevision; subject = responseSubject;
    }

    /** One controllable cycle. It invokes the hook only after a due, valid, pinned request. */
    public synchronized JsonNode pollOnce() throws Exception {
        if (pending != null) {
            if (!parseTime(pending.request.path("expires_at")).isAfter(Instant.now())) pending = null;
            else return submitPending();
        }
        if (revision == null) connect();
        String nonce = UUID.randomUUID().toString(); String observed = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString().replace("Z", "+00:00");
        ObjectNode body = mapper.createObjectNode(); body.put("key_id", keyId); body.put("instance_id", instanceId); body.put("nonce", nonce); body.put("observed_at", observed); body.put("signature", signature(bytes(POLL_DOMAIN, frame(config.getTenantId(), config.getAgentId(), keyId, revision, instanceId, nonce, observed))));
        JsonNode result = post(prefix() + "/sdk/poll", body); if (result.path("job").isNull() || result.get("job") == null) return null;
        JsonNode job = result.get("job"), request = job.get("request"); if (!job.isObject() || !job.path("lease_token").isTextual() || job.path("lease_token").asText().isBlank() || job.path("max_output_tokens").asInt(-1) != 128) throw new IllegalStateException("probe job is malformed");
        validateRequest(request); String content = hook.invoke(request.path("visible_prompt_utf8").asText(), 128); if (content == null || content.getBytes(StandardCharsets.UTF_8).length > 8192) throw new IllegalStateException("invalid isolated output");
        pending = new Pending(job, request, content); return preparePending();
    }

    private JsonNode preparePending() throws Exception {
        ObjectNode prepare = mapper.createObjectNode(); prepare.put("key_id", keyId); prepare.put("instance_id", instanceId); prepare.set("probe_run_id", pending.request.get("probe_run_id")); prepare.set("attempt", pending.request.get("attempt")); prepare.set("nonce", pending.request.get("nonce")); prepare.set("lease_token", pending.job.get("lease_token")); prepare.put("content", pending.content); prepare.put("finish_reason", "stop");
        JsonNode prepared = post(prefix() + "/sdk/prepare", prepare); pending.preparedId = required(prepared, "prepared_id"); pending.transcript = required(prepared, "transcript"); validateTranscript(pending.transcript, pending.request, pending.content); return submitPending();
    }

    private JsonNode submitPending() throws Exception {
        if (pending.preparedId == null) return preparePending();
        ObjectNode submit = mapper.createObjectNode(); submit.put("key_id", keyId); submit.put("instance_id", instanceId); submit.set("probe_run_id", pending.request.get("probe_run_id")); submit.set("attempt", pending.request.get("attempt")); submit.set("nonce", pending.request.get("nonce")); submit.set("lease_token", pending.job.get("lease_token")); submit.put("prepared_id", pending.preparedId); submit.put("signature", signature(pending.transcript.getBytes(StandardCharsets.UTF_8)));
        JsonNode submitted = post(prefix() + "/sdk/submit", submit); if (!"submitted".equals(submitted.path("status").asText()) || !pending.preparedId.equals(required(submitted, "prepared_id"))) throw new IllegalStateException("probe submit was not acknowledged"); pending = null; return submitted;
    }

    private boolean targetMatches(JsonNode value) { return value != null && value.isObject() && value.size() == 2 && config.getTenantId().equals(value.path("tenant_id").asText()) && config.getAgentId().equals(value.path("logical_agent_id").asText()); }
    private void validateRequest(JsonNode request) {
        if (request == null || !request.isObject() || !"1".equals(request.path("schema_version").asText()) || !"1".equals(request.path("serialization_version").asText())) throw new IllegalStateException("probe request has an unsupported schema");
        if (!targetMatches(request.get("target_agent_key")) || !revision.equals(request.path("registry_revision").asText()) || !subject.equals(request.path("transport_subject").asText())) throw new IllegalStateException("probe request targets another agent binding");
        String prompt = request.path("visible_prompt_utf8").asText(); if (!PROMPTS.contains(prompt) || !sha256(prompt).equals(request.path("visible_prompt_digest").asText())) throw new IllegalStateException("probe request has an unpinned raw prompt");
        if (!request.path("signature").isTextual() || request.path("signature").asText().isBlank() || !request.path("attempt").isIntegralNumber()) throw new IllegalStateException("probe request is incomplete");
        for (String name : new String[]{"probe_run_id", "nonce", "issued_at", "expires_at"}) if (!request.path(name).isTextual() || request.path(name).asText().isBlank()) throw new IllegalStateException("probe request is incomplete");
        if (!parseTime(request.path("expires_at")).isAfter(Instant.now())) throw new IllegalStateException("probe request is expired or unsigned");
    }

    private void validateTranscript(String raw, JsonNode request, String content) {
        JsonNode value; try { value = mapper.readTree(raw); } catch (Exception error) { throw new IllegalStateException("prepared transcript is not JSON", error); }
        if (value == null || !value.isObject() || !"1".equals(value.path("schema_version").asText()) || !"1".equals(value.path("serialization_version").asText()) || value.has("signature")) throw new IllegalStateException("prepared transcript is not unsigned schema 1");
        if (!targetMatches(value.get("target_agent_key")) || !targetMatches(value.get("actual_responder_agent_key"))) throw new IllegalStateException("prepared transcript targets another agent");
        for (String name : new String[]{"probe_run_id", "attempt", "nonce"}) if (!value.path(name).equals(request.path(name))) throw new IllegalStateException("prepared transcript does not bind the request");
        if (!subject.equals(value.path("actor_subject_binding").asText()) || !instanceId.equals(value.path("agent_instance_id").asText()) || !provider.equals(value.path("provider").asText()) || !model.equals(value.path("model").asText()) || !modelRevision.equals(value.path("model_revision").asText()) || !keyId.equals(value.path("response_signer_key_id").asText())) throw new IllegalStateException("prepared transcript does not bind local identity");
        if (!sha256(content).equals(value.path("provider_content_digest").asText()) || !"stop".equals(value.path("finish_reason").asText()) || !value.path("output_truncated").isBoolean() || value.path("output_truncated").asBoolean()) throw new IllegalStateException("prepared transcript does not bind model output");
        if (!"sdk-https:server-observed-window".equals(value.path("authenticated_session_ref").asText()) || !value.path("original_provider_response_digest").isNull() || !"clear".equals(value.path("context_audit_result").asText()) || !value.path("reported_effective_input_token_count").isIntegralNumber() || value.path("reported_effective_input_token_count").asInt() < 0 || value.path("reported_effective_input_token_count").asInt() > 4096) throw new IllegalStateException("prepared transcript has invalid server-observed controls");
        JsonNode controls = value.get("context_control_manifest"); if (controls == null || !controls.isObject() || controls.size() != CONTROL_FIELDS.size()) throw new IllegalStateException("prepared transcript reports non-isolated context"); for (var fields = controls.fields(); fields.hasNext();) { var field = fields.next(); JsonNode flag = field.getValue(); if (!CONTROL_FIELDS.contains(field.getKey()) || !flag.isBoolean() || flag.asBoolean()) throw new IllegalStateException("prepared transcript reports non-isolated context"); }
        Instant issued = parseTime(request.path("issued_at")), expires = parseTime(request.path("expires_at")), started = parseTime(value.path("started_at")), completed = parseTime(value.path("completed_at")), received = parseTime(value.path("received_at"));
        if (started.isBefore(issued) || completed.isBefore(started) || received.isBefore(completed) || received.isAfter(expires)) throw new IllegalStateException("prepared transcript has invalid observed timing");
    }

    private static String sha256(String value) { try { return hex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8))); } catch (Exception error) { throw new IllegalStateException("SHA-256 unavailable", error); } }
    public void start() {
        if (closed.get() || !started.compareAndSet(false, true)) return;
        Thread thread = new Thread(() -> {
            try {
                while (!closed.get()) {
                    try { pollOnce(); lastError = null; } catch (Exception error) { lastError = error; }
                    try { Thread.sleep(30_000L); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); return; }
                }
            } finally { started.set(false); }
        }, "haltstate-semiotic-probe");
        thread.setDaemon(true); thread.start();
    }
    @Override public void close() { closed.set(true); }
    public String getPublicKey() { return publicKey; }
    public String getKeyId() { return keyId; }
    public String getInstanceId() { return instanceId; }
    public String getRegistryRevision() { return revision; }
    public String getSubject() { return subject; }
    /** The last background-cycle failure; direct pollOnce callers receive errors directly. */
    public Exception getLastError() { return lastError; }
}
