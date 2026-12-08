// Copyright (c) 2025 Krystal Unity
// SPDX-License-Identifier: AGPL-3.0-only

import { describe, expect, it, vi, afterEach } from 'vitest';
import { createServer } from 'node:http';
import { createPublicKey, verify } from 'node:crypto';

describe('SemioticProbeConnection', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('derives a stable public identity and does not call the hook for an empty poll', async () => {
    const { SemioticProbeConnection } = await import('../src/semiotic-probe');
    const hook = vi.fn();
    const first = new SemioticProbeConnection({ tenantId: 'tenant-a', apiKey: 'test-key', agentId: 'agent-a', provider: 'example-provider', model: 'test', invokeIsolated: hook, baseUrl: 'https://haltstate.test/ops' });
    const second = new SemioticProbeConnection({ tenantId: 'tenant-a', apiKey: 'test-key', agentId: 'agent-a', provider: 'example-provider', model: 'test', invokeIsolated: hook, baseUrl: 'https://haltstate.test/ops' });
    expect(first.publicKey).toBe(second.publicKey);
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ state: 'active', registry_revision: 'revision-1', subject: 'subject-1', key_id: first.keyId })))
      .mockResolvedValueOnce(new Response(JSON.stringify({ job: null }))));
    await expect(first.pollOnce()).resolves.toBeNull();
    expect(hook).not.toHaveBeenCalled();
  });

  it('retains the signed pending challenge binding when completion has no binding fields', async () => {
    const { SemioticProbeConnection } = await import('../src/semiotic-probe');
    const connection = new SemioticProbeConnection({ tenantId: 'tenant-a', apiKey: 'test-key', agentId: 'agent-a', provider: 'example-provider', model: 'test', invokeIsolated: () => 'unused', baseUrl: 'https://haltstate.test/ops' });
    const challenge = { schema_version: 'haltstate.semiotic.enrollment.v1', tenant_id: 'tenant-a', agent_id: 'agent-a', key_id: connection.keyId, public_key: connection.publicKey, credential_digest: '62af8704764faf8ea82fc61ce9c4c3908b6cb97d463a634e9e587d7c885db0ef', subject: 'subject-1', enrollment_id: 'enroll-1', registry_revision: 'revision-1', expires_at: '2099-01-01T00:00:00+00:00', semantic_fingerprint: 'b'.repeat(64), transport_fingerprint: 'c'.repeat(64), stable_system_config_digest: 'd'.repeat(64) };
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ state: 'pending', key_id: connection.keyId, subject: 'subject-1', enrollment_id: 'enroll-1', expires_at: challenge.expires_at, challenge: JSON.stringify(challenge) })))
      .mockResolvedValueOnce(new Response(JSON.stringify({ enrollment_id: 'enroll-1', state: 'active' }))));
    await expect(connection.connect()).resolves.toEqual({ enrollment_id: 'enroll-1', state: 'active' });
  });

  it('uses a strict local HTTP fixture to retry stored evidence without reinvoking the hook', async () => {
    const { SemioticProbeConnection } = await import('../src/semiotic-probe');
    let connection: InstanceType<typeof SemioticProbeConnection>;
    let prepareCalls = 0; let submitCalls = 0; let lastTranscript = ''; const hook = vi.fn(() => 'model-output');
    const server = createServer(async (request, response) => {
      const body = await new Promise<string>((resolve) => { let raw = ''; request.on('data', (part) => { raw += part; }); request.on('end', () => resolve(raw)); });
      const send = (value: unknown, status = 200) => { response.writeHead(status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(value)); };
      expect(request.headers['x-tenant-id']).toBe('tenant-a'); expect(request.headers['x-api-key']).toBe('test-key');
      if (request.url?.endsWith('/sdk/connect')) return send({ state: 'active', key_id: connection.keyId, registry_revision: 'revision-1', subject: 'subject-1' });
      const now = new Date(); const issued = now.toISOString().replace('.000Z', '+00:00'); const expires = new Date(now.getTime() + 120_000).toISOString().replace('.000Z', '+00:00');
      const probeRequest = { schema_version: '1', serialization_version: '1', probe_run_id: 'run-1', attempt: 1, nonce: 'request-nonce', issued_at: issued, expires_at: expires, schedule_reason: 'weekly', target_agent_key: { logical_agent_id: 'agent-a', tenant_id: 'tenant-a' }, registry_revision: 'revision-1', transport_subject: 'subject-1', probe_id: 'fixed-anchor-v1', probe_family: 'fixed', visible_prompt_utf8: 'INIT\nPARSE ☲ ⇌ ∇ ⊕', visible_prompt_digest: '76a3995a298e1970dd781030fb49548d30adccf43b3aae2599fa016f76a756f0', challenge_digest: '76a3995a298e1970dd781030fb49548d30adccf43b3aae2599fa016f76a756f0', library_digest: 'a'.repeat(64), semantic_runtime_fingerprint_at_issue: 'b'.repeat(64), transport_binding_fingerprint_at_issue: 'c'.repeat(64), stable_system_config_digest_at_issue: 'd'.repeat(64), request_signer_key_id: 'server', signature: 'server-signature' };
      if (request.url?.endsWith('/sdk/poll')) return send({ job: { request: probeRequest, lease_token: 'lease-1', max_output_tokens: 128 } });
      if (request.url?.endsWith('/sdk/prepare')) {
        prepareCalls++; const content = JSON.parse(body).content; const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(content)); const contentDigest = Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
        const transcript = { schema_version: '1', serialization_version: '1', probe_run_id: 'run-1', attempt: 1, nonce: 'request-nonce', target_agent_key: probeRequest.target_agent_key, actual_responder_agent_key: probeRequest.target_agent_key, agent_instance_id: connection.instanceId, authenticated_session_ref: 'sdk-https:server-observed-window', actor_subject_binding: 'subject-1', provider: 'example-provider', model: 'test', model_revision: 'provider-managed-alias', stable_system_config_digest_actual: 'd'.repeat(64), adapter_semantic_behavior_version: 'haltstate-sdk-isolated-v1', sampling_parameter_digest: 'e'.repeat(64), semantic_runtime_fingerprint_actual: 'b'.repeat(64), transport_binding_fingerprint_actual: 'c'.repeat(64), effective_input_digest: 'f'.repeat(64), context_control_manifest: { conversation_history_enabled: false, probe_memory_enabled: false, long_term_memory_enabled: false, retrieval_enabled: false, tools_enabled: false, external_io_enabled: false, side_effects_enabled: false, training_capture_enabled: false, evaluation_capture_enabled: false }, context_audit_result: 'clear', context_audit_corpus_version: 'v1', context_audit_corpus_digest: 'a'.repeat(64), reported_effective_input_token_count: 20, tokenizer_id: 'utf8-byte-upper-bound', tokenizer_version: '1', started_at: issued, completed_at: issued, received_at: issued, provider_content_digest: contentDigest, original_provider_response_digest: null, finish_reason: 'stop', output_truncated: false, response_signer_key_id: connection.keyId };
        lastTranscript = JSON.stringify(transcript); return send({ prepared_id: 'prepared-1', transcript: lastTranscript });
      }
      if (request.url?.endsWith('/sdk/submit')) { submitCalls++; if (submitCalls > 1) { const raw = Buffer.from(connection.publicKey, 'base64'); const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' }); expect(verify(null, Buffer.from(lastTranscript), key, Buffer.from(JSON.parse(body).signature, 'base64'))).toBe(true); } return send(submitCalls === 1 ? { detail: 'retry' } : { status: 'submitted', prepared_id: 'prepared-1' }, submitCalls === 1 ? 503 : 200); }
      return send({}, 404);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address(); if (!address || typeof address === 'string') throw new Error('fixture has no TCP address');
    connection = new SemioticProbeConnection({ tenantId: 'tenant-a', apiKey: 'test-key', agentId: 'agent-a', provider: 'example-provider', model: 'test', invokeIsolated: hook, baseUrl: `http://127.0.0.1:${address.port}/ops` });
    await expect(connection.pollOnce()).rejects.toThrow('503');
    await expect(connection.pollOnce()).resolves.toMatchObject({ status: 'submitted' });
    expect(hook).toHaveBeenCalledTimes(1); expect(hook).toHaveBeenCalledWith('INIT\nPARSE ☲ ⇌ ∇ ⊕', 128); expect(prepareCalls).toBe(1); expect(submitCalls).toBe(2);
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  });

  it.each(['agent?x', 'agent#x', 'agent%x', 'agent/x', 'agent\\x', '../agent'])('rejects path-unsafe agent id %s', async (agentId) => {
    const { SemioticProbeConnection } = await import('../src/semiotic-probe');
    expect(() => new SemioticProbeConnection({ tenantId: 'tenant-a', apiKey: 'key', agentId, provider: 'example-provider', model: 'test', invokeIsolated: () => 'output', baseUrl: 'https://haltstate.test/ops' })).toThrow();
  });

  it.each(['ftp://localhost/ops', 'http://haltstate.test/ops', 'https://user:pass@haltstate.test/ops', 'https://haltstate.test/ops?next=x', 'https://haltstate.test/ops#fragment'])('rejects unsafe base URL %s', async (baseUrl) => {
    const { SemioticProbeConnection } = await import('../src/semiotic-probe');
    expect(() => new SemioticProbeConnection({ tenantId: 'tenant-a', apiKey: 'key', agentId: 'agent-a', provider: 'example-provider', model: 'test', invokeIsolated: () => 'output', baseUrl })).toThrow();
  });

  it('evicts expired cached evidence before a fresh poll and exposes a loop error', async () => {
    const { SemioticProbeConnection } = await import('../src/semiotic-probe');
    const seen: Error[] = [];
    const connection = new SemioticProbeConnection({ tenantId: 'tenant-a', apiKey: 'key', agentId: 'agent-a', provider: 'example-provider', model: 'test', invokeIsolated: () => 'output', baseUrl: 'https://haltstate.test/ops', onError: (error) => { seen.push(error); connection.close(); } });
    const raw = connection as any;
    raw.revision = 'revision-1'; raw.subject = 'subject-1'; raw.pending = { request: { expires_at: '2000-01-01T00:00:00+00:00' }, job: {}, content: 'cached', preparedId: 'prepared', transcript: 'cached' };
    raw.post = vi.fn().mockResolvedValue({ job: null });
    await expect(connection.pollOnce()).resolves.toBeNull();
    expect(raw.pending).toBeNull(); expect(raw.post.mock.calls[0][0]).toMatch(/\/sdk\/poll$/);
    const failure = new Error('transport failed'); raw.pollOnce = vi.fn().mockRejectedValue(failure);
    await connection.run();
    expect(raw.lastError).toBe(failure); expect(seen).toEqual([failure]);
  });
});
