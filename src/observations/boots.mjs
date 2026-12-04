import { day, fingerprint, identifier, iso, number, record, requireThat, utc } from '../contracts/value.mjs';
import { scopeKey } from '../trust/policy.mjs';
import { anchoredClock } from '../trust/window.mjs';
import { authenticateProof, decodeProofEnvelope, parseScope } from './receipt.mjs';

function parseBootClock(raw) {
  record(raw, 'bootClock', ['offsetLowSeconds', 'offsetHighSeconds', 'driftPpm']);
  const low = number(raw.offsetLowSeconds, 'bootClock.offsetLowSeconds', -86_400, 86_400);
  const high = number(raw.offsetHighSeconds, 'bootClock.offsetHighSeconds', -86_400, 86_400);
  requireThat(low <= high, 'invalid_clock_range', '开机时钟区间上下界颠倒');
  number(raw.driftPpm, 'bootClock.driftPpm', 0, 20_000);
  return raw;
}

export function registerBoot(journal, policyAt, request, at) {
  record(request, 'boot', ['id', 'operator', 'scope', 'startedAt', 'source', 'clock']);
  identifier(request.id, 'boot.id');
  identifier(request.operator, 'boot.operator');
  parseScope(request.scope, 'boot.scope');
  const startedAt = utc(request.startedAt, 'boot.startedAt');
  identifier(request.source, 'boot.source');
  parseBootClock(request.clock);
  requireThat(startedAt <= at, 'future_boot', '启动时间晚于登记时间');
  requireThat(at - startedAt <= 30 * day, 'boot_too_old', '开机登记超过三十日归档窗口');
  requireThat(!journal.bootRecord(request.id, at), 'boot_exists', '开机编号已使用');
  // 登记时确认该范围属于现行政策，防止向已注销的终端组写入会话。
  policyAt(startedAt, at);
  const event = journal.append('boot', request.id, at, {
    request, scope: request.scope, startedAt, source: request.source,
    clock: request.clock, recordedAt: iso(at),
  });
  return {
    id: request.id, sequence: event.seq, scope: request.scope,
    startedAt: iso(startedAt), source: request.source, clock: request.clock, recordedAt: iso(at),
  };
}

export function bootStatus(journal, id, known) {
  const event = journal.bootRecord(id, known);
  requireThat(event, 'unknown_boot', '没有找到开机登记');
  const proofs = journal.bootProofs(scopeKey(event.body.scope), id, known);
  return {
    id, scope: event.body.scope, startedAt: iso(event.body.startedAt),
    source: event.body.source, clock: event.body.clock, recordedAt: event.body.recordedAt,
    proofs: proofs.map((entry) => ({
      id: entry.body.request.body.id,
      correctedAt: iso(entry.body.correctedAt),
      source: entry.body.source,
      clock: entry.body.clock,
      recordedAt: iso(entry.at),
    })),
    queryAt: iso(known), knownAt: iso(known),
  };
}

export function registerTimeProof(journal, policyAt, request, at) {
  const receipt = decodeProofEnvelope(request);
  const previous = journal.timeProof(receipt.body.id);
  if (previous) {
    requireThat(fingerprint(previous.body.request) === receipt.digest,
      'proof_conflict', '凭证编号已经绑定不同的来件');
    return { duplicate: true, sequence: previous.seq, id: receipt.body.id, boot: receipt.body.boot };
  }
  requireThat(receipt.correctedAt <= at, 'future_proof', '校时时刻晚于凭证登记时间');
  requireThat(at - receipt.correctedAt <= 30 * day, 'proof_too_old', '凭证超过三十日归档窗口');
  const bootEvent = journal.bootRecord(receipt.body.boot, at);
  requireThat(bootEvent, 'unknown_boot', '凭证引用的开机登记不存在');
  requireThat(receipt.correctedAt >= bootEvent.body.startedAt,
    'proof_before_boot', '校时时刻早于本次开机启动时间');
  const policy = policyAt(receipt.correctedAt, at);
  const boot = bootEvent.body;
  authenticateProof(receipt, policy, boot);
  const event = journal.append('time-proof', scopeKey(boot.scope), at, {
    request: receipt.raw,
    scope: boot.scope,
    boot: receipt.body.boot,
    source: receipt.body.source,
    correctedAt: receipt.correctedAt,
    clock: receipt.body.clock,
    recordedAt: iso(at),
  });
  return {
    duplicate: false, sequence: event.seq, id: receipt.body.id,
    boot: receipt.body.boot, scope: boot.scope, correctedAt: iso(receipt.correctedAt),
    source: receipt.body.source, clock: receipt.body.clock, recordedAt: iso(at),
  };
}

// 依据某次观察挂接的开机登记和截至 known 已入账的凭证构造有效时钟模型。
// 历史时刻不认识的凭证不会参与（journal 查询带 known 上界）。
export function clockModelFor(journal, scope, bootId, known) {
  const bootEvent = journal.bootRecord(bootId, known);
  if (!bootEvent) return null;
  requireThat(scopeKey(bootEvent.body.scope) === scopeKey(scope), 'boot_scope_mismatch',
    '观察的核验范围与开机登记不一致');
  const proofs = journal.bootProofs(scopeKey(scope), bootId, known);
  const boot = {
    id: bootEvent.body.request.id,
    startedAt: bootEvent.body.startedAt,
    source: bootEvent.body.source,
    clock: bootEvent.body.clock,
  };
  return anchoredClock(boot, proofs.map((entry) => ({
    correctedAt: entry.body.correctedAt,
    source: entry.body.source,
    clock: entry.body.clock,
  })));
}
