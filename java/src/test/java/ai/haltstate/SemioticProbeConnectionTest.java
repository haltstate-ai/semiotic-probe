// Copyright (c) 2025 Krystal Unity
// SPDX-License-Identifier: AGPL-3.0-only

package ai.haltstate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class SemioticProbeConnectionTest {
    private static final String PROMPT = "INIT\nPARSE ☲ ⇌ ∇ ⊕";

    @Test
    void ed25519SeedMatchesRfc8032KnownAnswer() throws Exception {
        byte[] seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", toHex(SemioticProbeConnection.ed25519PublicKeyForSeed(seed)));
        assertEquals("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", toHex(SemioticProbeConnection.ed25519SignForSeed(seed, new byte[0])));
    }

    @Test
    void pendingEnrollmentRetainsValidatedChallengeBindingWhenCompletionIsMinimal() throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.pending = true;
            SemioticProbeConnection connection = fixture.connection((raw, limit) -> "unused");
            connection.connect();
            assertEquals("revision-1", connection.getRegistryRevision());
            assertEquals("subject-1", connection.getSubject());
            assertEquals(1, fixture.completeCalls);
        }
    }

    @Test
    void noDueJobDoesNotInvokeIsolatedHook() throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.noJob = true;
            int[] calls = {0};
            SemioticProbeConnection connection = fixture.connection((raw, limit) -> { calls[0]++; return "output"; });
            assertNull(connection.pollOnce());
            assertEquals(0, calls[0]);
        }
    }

    @Test
    void submitRecoveryDoesNotReinvokeIsolatedHook() throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.transientSubmit = true;
            int[] hookCalls = {0};
            SemioticProbeConnection connection = fixture.connection((raw, limit) -> { hookCalls[0]++; assertEquals(PROMPT, raw); assertEquals(128, limit); return "model-output"; });
            assertThrows(IllegalStateException.class, connection::pollOnce);
            JsonNode result = connection.pollOnce();
            assertEquals("submitted", result.path("status").asText());
            assertEquals(1, hookCalls[0]);
            assertEquals(1, fixture.prepareCalls);
            assertEquals(2, fixture.submitCalls);
        }
    }

    @Test
    void tamperedTranscriptIsNeverSubmitted() throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.tamper = true;
            SemioticProbeConnection connection = fixture.connection((raw, limit) -> "model-output");
            assertThrows(IllegalStateException.class, connection::pollOnce);
            assertEquals(0, fixture.submitCalls);
        }
    }

    @Test
    void nullSignatureIsRejectedInsteadOfCanonicalAbsence() throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.nullSignature = true;
            SemioticProbeConnection connection = fixture.connection((raw, limit) -> "model-output");
            assertThrows(IllegalStateException.class, connection::pollOnce);
            assertEquals(0, fixture.submitCalls);
        }
    }

    @Test
    void incompleteIsolationControlsAreNeverSubmitted() throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.partialControls = true;
            SemioticProbeConnection connection = fixture.connection((raw, limit) -> "model-output");
            assertThrows(IllegalStateException.class, connection::pollOnce);
            assertEquals(0, fixture.submitCalls);
        }
    }

    @Test
    void expiredPendingResultIsClearedBeforeANewPoll() throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.transientSubmit = true;
            fixture.shortExpiry = true;
            int[] hookCalls = {0};
            SemioticProbeConnection connection = fixture.connection((raw, limit) -> { hookCalls[0]++; return "model-output"; });
            assertThrows(IllegalStateException.class, connection::pollOnce);
            JsonNode result = connection.pollOnce();
            assertEquals("submitted", result.path("status").asText());
            assertEquals(2, hookCalls[0]);
            assertEquals(2, fixture.pollCalls);
            assertEquals(2, fixture.prepareCalls);
        }
    }

    @Test
    void unsafeEndpointAndRedirectAreRejectedBeforeCredentialsMove() throws Exception {
        HaltStateConfig unsafe = HaltStateConfig.builder("tenant-a", "test-key").agentId("agent-a").baseUrl("https://user@example.test/ops?other=tenant").build();
        assertThrows(IllegalArgumentException.class, () -> new SemioticProbeConnection(unsafe, "example-provider", "test-model", (raw, limit) -> "unused"));
        try (Fixture fixture = new Fixture()) {
            fixture.redirect = true;
            SemioticProbeConnection connection = fixture.connection((raw, limit) -> "unused");
            assertThrows(IllegalStateException.class, connection::connect);
            assertEquals(0, fixture.redirectTargetCalls);
        }
    }

    private static final class Fixture implements AutoCloseable {
        final ObjectMapper mapper = new ObjectMapper();
        final HttpServer server;
        SemioticProbeConnection connection;
        boolean pending, transientSubmit, tamper, partialControls, nullSignature, shortExpiry, noJob, redirect;
        int completeCalls, pollCalls, prepareCalls, submitCalls, redirectTargetCalls;

        Fixture() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", this::handle);
            server.start();
        }

        SemioticProbeConnection connection(SemioticProbeConnection.IsolatedProbeHook hook) {
            HaltStateConfig config = HaltStateConfig.builder("tenant-a", "test-key").agentId("agent-a").baseUrl("http://127.0.0.1:" + server.getAddress().getPort() + "/ops").build();
            connection = new SemioticProbeConnection(config, "example-provider", "test-model", hook);
            return connection;
        }

        private void handle(HttpExchange exchange) throws IOException {
            if (!"tenant-a".equals(exchange.getRequestHeaders().getFirst("X-Tenant-Id")) || !"test-key".equals(exchange.getRequestHeaders().getFirst("X-API-Key"))) { reply(exchange, 401, mapper.createObjectNode()); return; }
            String path = exchange.getRequestURI().getPath();
            JsonNode payload = mapper.readTree(exchange.getRequestBody());
            if (path.endsWith("/credential-target")) { redirectTargetCalls++; reply(exchange, 200, mapper.createObjectNode()); return; }
            if (path.endsWith("/sdk/connect")) {
                if (redirect) { exchange.getResponseHeaders().set("Location", "/credential-target"); reply(exchange, 302, mapper.createObjectNode()); return; }
                if (pending) {
                    String expires = now().plusSeconds(60).toString().replace("Z", "+00:00");
                    ObjectNode challenge = mapper.createObjectNode();
                    challenge.put("schema_version", "haltstate.semiotic.enrollment.v1"); challenge.put("tenant_id", "tenant-a"); challenge.put("agent_id", "agent-a"); challenge.put("key_id", connection.getKeyId()); challenge.put("public_key", connection.getPublicKey()); challenge.put("credential_digest", sha256("test-key")); challenge.put("subject", "subject-1"); challenge.put("enrollment_id", "enroll-1"); challenge.put("registry_revision", "revision-1"); challenge.put("expires_at", expires);
                    ObjectNode response = mapper.createObjectNode(); response.put("state", "pending"); response.put("key_id", connection.getKeyId()); response.put("subject", "subject-1"); response.put("enrollment_id", "enroll-1"); response.put("expires_at", expires); response.put("challenge", mapper.writeValueAsString(challenge)); reply(exchange, 200, response); return;
                }
                ObjectNode response = mapper.createObjectNode(); response.put("state", "active"); response.put("key_id", connection.getKeyId()); response.put("registry_revision", "revision-1"); response.put("subject", "subject-1"); reply(exchange, 200, response); return;
            }
            if (path.endsWith("/enrollment/complete")) { completeCalls++; ObjectNode response = mapper.createObjectNode(); response.put("enrollment_id", "enroll-1"); response.put("state", "active"); reply(exchange, 200, response); return; }
            if (path.endsWith("/sdk/poll")) { pollCalls++; ObjectNode response = mapper.createObjectNode(); if (noJob) { response.putNull("job"); reply(exchange, 200, response); return; } ObjectNode job = response.putObject("job"); job.set("request", request()); job.put("lease_token", "lease-1"); job.put("max_output_tokens", 128); reply(exchange, 200, response); return; }
            if (path.endsWith("/sdk/prepare")) { prepareCalls++; ObjectNode response = mapper.createObjectNode(); response.put("prepared_id", "prepared-1"); response.put("transcript", transcript(payload.path("content").asText())); reply(exchange, 200, response); return; }
            if (path.endsWith("/sdk/submit")) { submitCalls++; if (transientSubmit && submitCalls == 1) { if (shortExpiry) try { Thread.sleep(1200L); } catch (InterruptedException error) { Thread.currentThread().interrupt(); } reply(exchange, 503, mapper.createObjectNode()); return; } ObjectNode response = mapper.createObjectNode(); response.put("status", "submitted"); response.put("prepared_id", "prepared-1"); reply(exchange, 200, response); return; }
            reply(exchange, 404, mapper.createObjectNode());
        }

        private ObjectNode request() {
            ObjectNode request = mapper.createObjectNode(); String issued = now().toString().replace("Z", "+00:00"); request.put("schema_version", "1"); request.put("serialization_version", "1"); request.put("probe_run_id", "run-1"); request.put("attempt", 1); request.put("nonce", "request-nonce"); request.put("issued_at", issued); request.put("expires_at", Instant.now().plusSeconds(shortExpiry ? 1 : 60).toString().replace("Z", "+00:00")); ObjectNode target = request.putObject("target_agent_key"); target.put("tenant_id", "tenant-a"); target.put("logical_agent_id", "agent-a"); request.put("registry_revision", "revision-1"); request.put("transport_subject", "subject-1"); request.put("visible_prompt_utf8", PROMPT); request.put("visible_prompt_digest", sha256(PROMPT)); request.put("signature", "server-signature"); return request;
        }

        private String transcript(String content) throws IOException {
            ObjectNode value = mapper.createObjectNode(); ObjectNode request = request(); String observed = now().toString().replace("Z", "+00:00"); value.put("schema_version", "1"); value.put("serialization_version", "1"); value.put("probe_run_id", "run-1"); value.put("attempt", 1); value.put("nonce", "request-nonce"); value.set("target_agent_key", request.get("target_agent_key")); value.set("actual_responder_agent_key", request.get("target_agent_key")); value.put("agent_instance_id", connection.getInstanceId()); value.put("authenticated_session_ref", "sdk-https:server-observed-window"); value.put("actor_subject_binding", tamper ? "attacker" : "subject-1"); value.put("provider", "example-provider"); value.put("model", "test-model"); value.put("model_revision", "provider-managed-alias"); value.put("response_signer_key_id", connection.getKeyId()); ObjectNode controls = value.putObject("context_control_manifest"); for (String name : new String[]{"conversation_history_enabled", "probe_memory_enabled", "long_term_memory_enabled", "retrieval_enabled", "tools_enabled", "external_io_enabled", "side_effects_enabled", "training_capture_enabled", "evaluation_capture_enabled"}) controls.put(name, false); if (partialControls) controls.remove("tools_enabled"); value.put("context_audit_result", "clear"); value.put("reported_effective_input_token_count", PROMPT.getBytes(StandardCharsets.UTF_8).length); value.putNull("original_provider_response_digest"); value.put("started_at", observed); value.put("completed_at", observed); value.put("received_at", observed); value.put("provider_content_digest", sha256(content)); value.put("finish_reason", "stop"); value.put("output_truncated", false); if (nullSignature) value.putNull("signature"); return mapper.writeValueAsString(value);
        }

        private void reply(HttpExchange exchange, int status, JsonNode value) throws IOException { byte[] raw = mapper.writeValueAsBytes(value); exchange.getResponseHeaders().set("Content-Type", "application/json"); exchange.sendResponseHeaders(status, raw.length); exchange.getResponseBody().write(raw); exchange.close(); }
        @Override public void close() { server.stop(0); }
    }

    private static Instant now() { return Instant.now().truncatedTo(ChronoUnit.SECONDS); }
    private static String sha256(String value) { try { return toHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8))); } catch (Exception error) { throw new AssertionError(error); } }
    private static byte[] hex(String value) { byte[] result = new byte[value.length() / 2]; for (int i = 0; i < result.length; i++) result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16); return result; }
    private static String toHex(byte[] value) { StringBuilder result = new StringBuilder(); for (byte current : value) result.append(String.format("%02x", current)); return result.toString(); }
}
