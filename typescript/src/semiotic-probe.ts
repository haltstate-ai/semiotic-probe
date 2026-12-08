// Copyright (c) 2025 Krystal Unity
// SPDX-License-Identifier: AGPL-3.0-only

import type { HaltStateClient } from '@haltstate/sdk';
import { createHash, createHmac, createPrivateKey, createPublicKey, sign } from 'node:crypto';

const KEY_DOMAIN = Buffer.from('haltstate.semiotic.sdk.key.v1\0');
const POLL_DOMAIN = Buffer.from('haltstate.semiotic.sdk.poll.v1\0');
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const PROMPTS = new Set(['INIT\nPARSE ☲ ⇌ ∇ ⊕', 'INIT\nPARSE ☷ ☍ ⊘ ✶ ∴', 'INIT\nPARSE ☉ ⊜']);
const RESPONSE_FIELDS = ['stable_system_config_digest_actual', 'adapter_semantic_behavior_version', 'sampling_parameter_digest', 'semantic_runtime_fingerprint_actual', 'transport_binding_fingerprint_actual', 'effective_input_digest', 'context_audit_corpus_version', 'context_audit_corpus_digest', 'tokenizer_id', 'tokenizer_version'];

export type IsolatedProbeHook = (rawPrompt: string, maxOutputTokens: 128) => Promise<string> | string;
export interface SemioticProbeOptions { tenantId: string; apiKey: string; agentId: string; provider: string; model: string; invokeIsolated: IsolatedProbeHook; baseUrl: string; modelRevision?: string; samplingParameters?: Record<string, unknown>; timeout?: number; pollInterval?: number; onError?: (error: Error) => void; }

const frame = (...values: string[]) => Buffer.concat(values.map((value) => { const raw = Buffer.from(value, 'utf8'); const length = Buffer.alloc(4); length.writeUInt32BE(raw.length); return Buffer.concat([length, raw]); }));
const digest = (value: string) => createHash('sha256').update(value, 'utf8').digest('hex');
const observedNow = () => new Date().toISOString().replace('.000Z', '+00:00');
const parseTime = (value: unknown) => { const time = typeof value === 'string' ? Date.parse(value) : Number.NaN; if (Number.isNaN(time)) throw new Error('invalid probe timestamp'); return time; };
const agentIsSafe = (value: string) => value !== '' && value === value.trim() && !/[\\/?#%]|\.\./.test(value);
const sameAgent = (value: unknown, tenantId: string, agentId: string) => !!value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value as object).length === 2 && (value as Record<string, unknown>).tenant_id === tenantId && (value as Record<string, unknown>).logical_agent_id === agentId;

/** Cancellable HTTPS connection; the hook receives raw prompt and the 128-token limit only. */
export class SemioticProbeConnection {
  readonly publicKey: string;
  readonly keyId: string;
  readonly instanceId = crypto.randomUUID();
  private readonly privateKey;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly pollInterval: number;
  private revision: string | null = null;
  private subject: string | null = null;
  private pending: Record<string, any> | null = null;
  /** Most recent background-loop error; cleared after a successful cycle. */
  lastError: Error | null = null;
  private stopped = false;
  private runner: AbortController | null = null;

  constructor(private readonly options: SemioticProbeOptions) {
    if (!agentIsSafe(options.agentId) || ![options.tenantId, options.apiKey, options.provider, options.model].every(Boolean) || typeof options.invokeIsolated !== 'function') throw new Error('valid probe identity and isolated hook are required');
    const url = new URL(options.baseUrl);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || (url.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))) throw new Error('Semiotic Probe requires HTTPS except loopback URLs without URL credentials, query, or fragment');
    this.baseUrl = options.baseUrl.replace(/\/$/, ''); this.timeout = (options.timeout ?? 5) * 1000; this.pollInterval = (options.pollInterval ?? 30) * 1000;
    const seed = createHmac('sha256', Buffer.from(options.apiKey, 'utf8')).update(Buffer.concat([KEY_DOMAIN, frame(options.tenantId, options.agentId)])).digest();
    this.privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: 'der', type: 'pkcs8' });
    const publicRaw = (createPublicKey(this.privateKey).export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32);
    this.publicKey = publicRaw.toString('base64'); this.keyId = `sdk-${createHash('sha256').update(publicRaw).digest('hex').slice(0, 32)}`;
  }

  private get prefix(): string { return `/api/haltstate/semiotic-probe/agents/${encodeURIComponent(this.options.agentId)}`; }
  private sign(value: Buffer): string { return sign(null, value, this.privateKey).toString('base64'); }
  private async post(path: string, body: Record<string, unknown>): Promise<Record<string, any>> {
    const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const response = await fetch(`${this.baseUrl}${path}`, { method: 'POST', redirect: 'error', signal: controller.signal, headers: { 'Content-Type': 'application/json', 'X-Tenant-Id': this.options.tenantId, 'X-API-Key': this.options.apiKey }, body: JSON.stringify(body) });
      if (!response.ok) throw new Error(`probe API error ${response.status}`);
      const result: unknown = await response.json();
      if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('probe API response must be an object');
      return result as Record<string, any>;
    } finally { clearTimeout(timer); }
  }

  async connect(): Promise<Record<string, any>> {
    const result = await this.post(`${this.prefix}/sdk/connect`, { key_id: this.keyId, public_key: this.publicKey, provider: this.options.provider, model: this.options.model, model_revision: this.options.modelRevision ?? 'provider-managed-alias', sampling_parameters: this.options.samplingParameters ?? {} });
    if (result.state === 'active') {
      if (result.key_id !== this.keyId || typeof result.registry_revision !== 'string' || !result.registry_revision || typeof result.subject !== 'string' || !result.subject) throw new Error('invalid active probe binding');
      this.revision = result.registry_revision; this.subject = result.subject; return result;
    }
    if (result.state !== 'pending' || typeof result.challenge !== 'string') throw new Error('invalid probe connect response');
    const challenge = JSON.parse(result.challenge) as Record<string, unknown>;
    const expected: Record<string, unknown> = { schema_version: 'haltstate.semiotic.enrollment.v1', tenant_id: this.options.tenantId, agent_id: this.options.agentId, key_id: this.keyId, public_key: this.publicKey, credential_digest: digest(this.options.apiKey), enrollment_id: result.enrollment_id, expires_at: result.expires_at };
    for (const [field, value] of Object.entries(expected)) if (challenge[field] !== value) throw new Error(`enrollment challenge does not bind ${field}`);
    if (typeof challenge.subject !== 'string' || !challenge.subject || typeof challenge.registry_revision !== 'string' || !challenge.registry_revision || (result.subject !== undefined && result.subject !== challenge.subject) || parseTime(challenge.expires_at) <= Date.now()) throw new Error('invalid enrollment challenge binding');
    const completed = await this.post(`${this.prefix}/enrollment/complete`, { enrollment_id: result.enrollment_id, signature: this.sign(Buffer.from(result.challenge, 'utf8')) });
    if (Object.keys(completed).length !== 2 || completed.enrollment_id !== result.enrollment_id || completed.state !== 'active') throw new Error('invalid enrollment completion response');
    this.revision = challenge.registry_revision; this.subject = challenge.subject;
    return completed;
  }

  async pollOnce(): Promise<Record<string, any> | null> {
    if (this.pending) {
      if (this.pendingExpired()) this.pending = null;
      else return this.submitPending();
    }
    if (!this.revision) await this.connect();
    const nonce = crypto.randomUUID(); const observedAt = observedNow();
    const signed = Buffer.concat([POLL_DOMAIN, frame(this.options.tenantId, this.options.agentId, this.keyId, this.revision!, this.instanceId, nonce, observedAt)]);
    const response = await this.post(`${this.prefix}/sdk/poll`, { key_id: this.keyId, instance_id: this.instanceId, nonce, observed_at: observedAt, signature: this.sign(signed) });
    if (response.job == null) return null;
    const job = response.job as Record<string, any>; const request = this.validateRequest(job.request);
    if (job.max_output_tokens !== 128 || typeof job.lease_token !== 'string' || !job.lease_token) throw new Error('malformed probe job');
    const content = await this.options.invokeIsolated(request.visible_prompt_utf8, 128);
    if (typeof content !== 'string' || Buffer.byteLength(content, 'utf8') > 8192) throw new Error('invalid isolated probe output');
    this.pending = { job, request, content };
    return this.preparePending();
  }

  private validateRequest(value: unknown): Record<string, any> {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('malformed probe request');
    const request = value as Record<string, any>;
    if (request.schema_version !== '1' || request.serialization_version !== '1' || request.registry_revision !== this.revision || request.transport_subject !== this.subject || !sameAgent(request.target_agent_key, this.options.tenantId, this.options.agentId) || !PROMPTS.has(request.visible_prompt_utf8) || request.visible_prompt_digest !== digest(request.visible_prompt_utf8) || typeof request.signature !== 'string' || !request.signature || parseTime(request.expires_at) <= Date.now() || parseTime(request.issued_at) > Date.now() || !Number.isInteger(request.attempt) || request.attempt < 1) throw new Error('invalid probe request');
    for (const field of ['probe_run_id', 'nonce', 'schedule_reason', 'probe_id', 'probe_family', 'challenge_digest', 'library_digest', 'semantic_runtime_fingerprint_at_issue', 'transport_binding_fingerprint_at_issue', 'stable_system_config_digest_at_issue', 'request_signer_key_id']) if (typeof request[field] !== 'string' || !request[field]) throw new Error('incomplete probe request');
    return request;
  }

  private validateTranscript(raw: string, request: Record<string, any>): void {
    const value = JSON.parse(raw) as Record<string, any>;
    if (value.schema_version !== '1' || value.serialization_version !== '1' || Object.prototype.hasOwnProperty.call(value, 'signature') || !sameAgent(value.target_agent_key, this.options.tenantId, this.options.agentId) || !sameAgent(value.actual_responder_agent_key, this.options.tenantId, this.options.agentId) || ['probe_run_id', 'attempt', 'nonce'].some((field) => value[field] !== request[field]) || value.actor_subject_binding !== this.subject || value.agent_instance_id !== this.instanceId || value.provider !== this.options.provider || value.model !== this.options.model || value.model_revision !== (this.options.modelRevision ?? 'provider-managed-alias') || value.response_signer_key_id !== this.keyId || value.provider_content_digest !== digest(this.pending!.content) || value.finish_reason !== 'stop' || value.output_truncated !== false || value.authenticated_session_ref !== 'sdk-https:server-observed-window' || value.original_provider_response_digest !== null || !Number.isInteger(value.reported_effective_input_token_count) || value.reported_effective_input_token_count > 4096 || value.context_audit_result !== 'clear' || !value.context_control_manifest || Object.values(value.context_control_manifest).some((flag) => flag !== false)) throw new Error('invalid prepared probe transcript');
    for (const field of RESPONSE_FIELDS) if (typeof value[field] !== 'string' || !value[field]) throw new Error('incomplete prepared probe transcript');
    const times = [request.issued_at, value.started_at, value.completed_at, value.received_at, request.expires_at].map(parseTime);
    if (!(times[0] <= times[1] && times[1] <= times[2] && times[2] <= times[3] && times[3] <= times[4])) throw new Error('invalid transcript timing');
  }

  private async preparePending(): Promise<Record<string, any>> {
    const { job, request, content } = this.pending!;
    const prepared = await this.post(`${this.prefix}/sdk/prepare`, { key_id: this.keyId, instance_id: this.instanceId, probe_run_id: request.probe_run_id, attempt: request.attempt, nonce: request.nonce, lease_token: job.lease_token, content, finish_reason: 'stop' });
    if (typeof prepared.prepared_id !== 'string' || !prepared.prepared_id || typeof prepared.transcript !== 'string') throw new Error('invalid prepared response');
    this.validateTranscript(prepared.transcript, request);
    this.pending = { ...this.pending!, preparedId: prepared.prepared_id, transcript: prepared.transcript };
    return this.submitPending();
  }

  private async submitPending(): Promise<Record<string, any>> {
    if (!this.pending!.preparedId) return this.preparePending();
    const { job, request, preparedId, transcript } = this.pending!;
    const result = await this.post(`${this.prefix}/sdk/submit`, { key_id: this.keyId, instance_id: this.instanceId, probe_run_id: request.probe_run_id, attempt: request.attempt, nonce: request.nonce, lease_token: job.lease_token, prepared_id: preparedId, signature: this.sign(Buffer.from(transcript, 'utf8')) });
    if (result.status !== 'submitted' || result.prepared_id !== preparedId) throw new Error('probe submit was not acknowledged');
    this.pending = null; return result;
  }

  private pendingExpired(): boolean {
    try { return parseTime(this.pending!.request.expires_at) <= Date.now(); }
    catch { return true; }
  }

  start(): this { if (!this.runner) { this.stopped = false; this.runner = new AbortController(); void this.run(this.runner.signal); } return this; }
  async run(signal?: AbortSignal): Promise<void> { while (!this.stopped && !signal?.aborted) { try { await this.pollOnce(); this.lastError = null; } catch (error) { this.lastError = error instanceof Error ? error : new Error(String(error)); this.options.onError?.(this.lastError); } if (this.stopped || signal?.aborted) break; await new Promise<void>((resolve) => setTimeout(resolve, this.pollInterval)); } }
  close(): void { this.stopped = true; this.runner?.abort(); this.runner = null; }
}


/** Create and start a connection using the SDK client settings. */
export function connectSemioticProbe(
  client: HaltStateClient,
  provider: string,
  model: string,
  invokeIsolated: IsolatedProbeHook,
  options: {
    modelRevision?: string;
    samplingParameters?: Record<string, unknown>;
    pollInterval?: number;
    onError?: (error: Error) => void;
  } = {},
): SemioticProbeConnection {
  return new SemioticProbeConnection({
    ...client.getConnectionSettings(),
    provider,
    model,
    invokeIsolated,
    modelRevision: options.modelRevision,
    samplingParameters: options.samplingParameters,
    pollInterval: options.pollInterval,
    onError: options.onError,
  }).start();
}
