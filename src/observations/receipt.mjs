import { createPublicKey, verify } from 'node:crypto';
import {
  base64url, canonical, digestValue, dnsName, fingerprint, flag, identifier, list,
  number, record, requireThat, select, utc,
} from '../contracts/value.mjs';
import { binding, ciphers, scopeKey, signatures, versions } from '../trust/policy.mjs';

const context = 'market-terminal-trust/observation/v1\n';
const proofContext = 'market-terminal-trust/time-proof/v1\n';

export function messageFor(body) {
  return Buffer.from(context + canonical(body), 'utf8');
}

export function proofMessageFor(body) {
  return Buffer.from(proofContext + canonical(body), 'utf8');
}

export function parseScope(raw, field = 'scope') {
  record(raw, field, ['site', 'service', 'profile']);
  for (const [key, value] of Object.entries(raw)) identifier(value, field + '.' + key);
  return raw;
}

function parseCertificate(raw, label) {
  record(raw, label, ['id', 'issuer', 'notBefore', 'notAfter', 'signature', 'usage', 'names']);
  digestValue(raw.id, label + '.id');
  digestValue(raw.issuer, label + '.issuer');
  const notBefore = utc(raw.notBefore, label + '.notBefore');
  const notAfter = utc(raw.notAfter, label + '.notAfter');
  requireThat(notAfter > notBefore, 'invalid_validity', label + ' 的证书区间无效');
  select(raw.signature, signatures, label + '.signature');
  select(raw.usage, ['server', 'ca'], label + '.usage');
  list(raw.names, label + '.names', (value, field) => dnsName(value, field, { wildcard: true }), { min: 0 });
  requireThat(raw.usage === 'server' ? raw.names.length > 0 : raw.names.length === 0,
    'invalid_usage', label + ' 的名称与证书用途矛盾');
  return raw;
}

function parseClock(raw) {
  record(raw, 'clock', ['offsetLowSeconds', 'offsetHighSeconds', 'driftPpm']);
  const low = number(raw.offsetLowSeconds, 'clock.offsetLowSeconds', -86_400, 86_400);
  const high = number(raw.offsetHighSeconds, 'clock.offsetHighSeconds', -86_400, 86_400);
  requireThat(low <= high, 'invalid_clock_range', '终端时钟区间上下界颠倒');
  number(raw.driftPpm, 'clock.driftPpm', 0, 20_000);
  return raw;
}

function parseReply(raw) {
  const fields = ['kind', 'tlsVersion', 'cipher', 'anchor', 'chain', 'pathVerified'];
  record(raw, 'reply', ['kind'], fields.slice(1));
  if (raw.kind === 'timeout') {
    record(raw, 'reply', ['kind']);
    return raw;
  }
  record(raw, 'reply', fields);
  select(raw.kind, ['handshake'], 'reply.kind');
  select(raw.tlsVersion, versions, 'reply.tlsVersion');
  select(raw.cipher, ciphers, 'reply.cipher');
  digestValue(raw.anchor, 'reply.anchor');
  flag(raw.pathVerified, 'reply.pathVerified');
  list(raw.chain, 'reply.chain', parseCertificate, { max: 8, key: (part) => part.id });
  return raw;
}

export function decodeEnvelope(raw) {
  record(raw, 'envelope', ['body', 'signature']);
  const { body } = raw;
  record(body, 'body', ['id', 'observer', 'scope', 'capturedAt', 'sni', 'clock', 'reply'], ['boot']);
  identifier(body.id, 'body.id');
  identifier(body.observer, 'body.observer');
  parseScope(body.scope, 'body.scope');
  const capturedAt = utc(body.capturedAt, 'body.capturedAt');
  if (Object.hasOwn(body, 'boot')) identifier(body.boot, 'body.boot');
  dnsName(body.sni, 'body.sni');
  parseClock(body.clock);
  parseReply(body.reply);
  const signature = base64url(raw.signature, 'signature', 64);
  return { raw, body, capturedAt, signature, digest: fingerprint(raw) };
}

export function decodeProofEnvelope(raw) {
  record(raw, 'proofEnvelope', ['body', 'signature']);
  const { body } = raw;
  record(body, 'proofBody', ['id', 'observer', 'scope', 'boot', 'source', 'correctedAt', 'clock']);
  identifier(body.id, 'proofBody.id');
  identifier(body.observer, 'proofBody.observer');
  parseScope(body.scope, 'proofBody.scope');
  identifier(body.boot, 'proofBody.boot');
  identifier(body.source, 'proofBody.source');
  const correctedAt = utc(body.correctedAt, 'proofBody.correctedAt');
  parseProofClock(body.clock);
  const signature = base64url(raw.signature, 'signature', 64);
  return { raw, body, correctedAt, signature, digest: fingerprint(raw) };
}

function parseProofClock(raw) {
  record(raw, 'proofClock', ['offsetLowSeconds', 'offsetHighSeconds']);
  const low = number(raw.offsetLowSeconds, 'proofClock.offsetLowSeconds', -86_400, 86_400);
  const high = number(raw.offsetHighSeconds, 'proofClock.offsetHighSeconds', -86_400, 86_400);
  requireThat(low <= high, 'invalid_clock_range', '校时凭证时钟区间上下界颠倒');
  return raw;
}

export function authenticateProof(receipt, policy, boot) {
  const { body } = receipt;
  const observer = policy.observers.get(body.observer);
  requireThat(observer, 'untrusted_observer', '采集方未在政策中登记');
  const key = createPublicKey({ key: Buffer.from(observer.publicKey, 'base64url'), format: 'der', type: 'spki' });
  requireThat(verify(null, proofMessageFor(body), key, receipt.signature), 'invalid_signature', '凭证签名与登记公钥不匹配');
  requireThat(observer.sites.includes(body.scope.site), 'untrusted_observer', '采集方无此站点许可');
  const target = binding(policy, body.scope);
  requireThat(target, 'unknown_scope', '凭证不属于已登记站点、服务和终端组');
  requireThat(scopeKey(boot.scope) === scopeKey(body.scope), 'proof_scope_mismatch', '凭证核验范围与开机登记不一致');
  requireThat(boot.source === body.source, 'proof_source_mismatch', '凭证来源与开机登记获准的校时来源不一致');
  return target;
}

export function authenticate(receipt, policy) {
  const { body } = receipt;
  const observer = policy.observers.get(body.observer);
  requireThat(observer?.sites.includes(body.scope.site), 'untrusted_observer', '采集方无此站点许可');
  const key = createPublicKey({ key: Buffer.from(observer.publicKey, 'base64url'), format: 'der', type: 'spki' });
  requireThat(verify(null, messageFor(body), key, receipt.signature), 'invalid_signature', '来件签名与登记公钥不匹配');
  const target = binding(policy, body.scope);
  requireThat(target, 'unknown_scope', '来件不属于已登记站点、服务和终端组');
  return target;
}

export function observationIdentity(receipt) {
  const { body } = receipt;
  return {
    id: body.id,
    observer: body.observer,
    scope: body.scope,
    capturedAt: body.capturedAt,
    digest: receipt.digest,
  };
}
