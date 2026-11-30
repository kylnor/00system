'use strict';

const { createPublicKey, verify } = require('node:crypto');
const { z } = require('zod');
const { VaultError, hash, checked, MAX_CAPTURE_CHARS, attestation, signature } = require('./schema');

const originAuthority = {
  typed_owner: 'user_statement',
  assistant_final: 'assistant_report',
  outside: 'tool_evidence',
};
const maxPacket = 1024 * 1024;
const event = attestation.omit({ signature: true }).extend({
  schema: z.literal(1),
  text: z.string().max(MAX_CAPTURE_CHARS).refine(value => value.isWellFormed()),
  event_at: z.string().datetime({ offset: true }),
});
const packet = z.object({
  principal: z.string().min(1).max(80),
  payload: z.string().regex(/^[A-Za-z0-9+/=]+$/),
  signature,
}).strict();

function decodePacket(value, principal) {
  const envelope = checked(packet, value, 'Invalid signed capture packet.');
  if (envelope.principal !== principal || envelope.payload.length > maxPacket) {
    throw new VaultError('Invalid signed capture packet.');
  }
  const payload = Buffer.from(envelope.payload, 'base64');
  const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload));
  if (typeof parsed?.text === 'string' && parsed.text.length > MAX_CAPTURE_CHARS) {
    throw new VaultError('Capture text exceeds its character limit.');
  }
  return { input: checked(event, parsed, 'Invalid launcher capture event.'), signature: envelope.signature };
}

function threadReference(link) {
  if (typeof link !== 'string' || link.length > 300 || link !== link.trim() ||
      !/^t3-thread:\/\/v2\/[A-Za-z0-9:_-]{1,128}\/[A-Za-z0-9:%._~-]{1,240}$/.test(link)) return undefined;
  return `thread-sha256:${hash(link)}`;
}

function signatureBytes(principal, input) {
  const { harness, session, event, origin, event_at, source, text } = input;
  return Buffer.from(JSON.stringify([
    '00system capture v2', principal, harness, session, event, origin,
    event_at, source ?? null, hash(text),
  ]));
}

function verifySignature(caller, input, sig, keys) {
  const pin = caller.hook?.public_key;
  if (!pin) return false;
  let key = keys?.get(pin);
  if (key === undefined) {
    const imported = createPublicKey({ key: Buffer.from(pin, 'base64'), type: 'spki', format: 'der' });
    key = imported.asymmetricKeyType === 'ed25519' ? imported : null;
    keys?.set(pin, key);
  }
  return key !== null &&
    verify(null, signatureBytes(caller.name, input), key, Buffer.from(sig, 'base64'));
}

function eventPayload(input) {
  const { harness, session, event, origin, source } = input;
  return {
    key: hash(JSON.stringify([harness, session, event, origin])),
    kind: 'session',
    title: `${harness} ${origin.replace('_', ' ')}`,
    body: input.text,
    event_at: input.event_at,
    sources: [`capture:${harness}/${hash(session)}/${hash(event)}`, ...(source ? [source] : [])],
  };
}

function verifyCaptured(doc, policy, keys) {
  const meta = doc.metadata;
  const { signature: sig, ...claims } = meta.attestation;
  const caller = policy.callers.find(entry => entry.name === meta.captured_by);
  const input = { ...claims, event_at: meta.event_at, text: doc.lines.slice(doc.bodyAt + 1, -1).join('\n') };
  const payload = eventPayload(input);
  const writer = caller?.writer;
  const expectedId = `e-${hash(JSON.stringify([meta.captured_by, payload.key]))}`;
  const digest = hash(JSON.stringify([writer?.author, writer?.authority, payload]));
  let valid = false;
  try {
    valid = caller?.hook?.harness === claims.harness && verifySignature(caller, input, sig, keys);
  } catch {
    // An unavailable verifier or malformed key cannot establish provenance.
  }
  if (!valid || !Object.hasOwn(originAuthority, claims.origin) || originAuthority[claims.origin] !== meta.authority ||
      writer?.author?.id !== meta.author.id || writer?.author?.role !== meta.author.role || writer?.authority !== meta.authority ||
      (claims.origin === 'typed_owner' && meta.author.id !== policy.owner) ||
      (claims.origin === 'outside' && !claims.source) ||
      meta.id !== expectedId || meta.event_digest !== digest || meta.scope !== 'sources' || meta.status !== 'active' ||
      meta.kind !== payload.kind || meta.title !== payload.title ||
      JSON.stringify(meta.sources) !== JSON.stringify(payload.sources) ||
      meta.project || meta.aliases || meta.corrects || meta.superseded_by || meta.rationale || meta.revisit_if) {
    throw new VaultError('Capture does not match its signed launcher evidence.');
  }
}

module.exports = {
  originAuthority,
  maxPacket,
  decodePacket,
  threadReference,
  signatureBytes,
  verifySignature,
  eventPayload,
  verifyCaptured,
};
