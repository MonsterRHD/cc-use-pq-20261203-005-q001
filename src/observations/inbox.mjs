import { day, iso, requireThat } from '../contracts/value.mjs';
import { scopeKey } from '../trust/policy.mjs';
import { classify } from '../trust/assessment.mjs';
import { declaredClock } from '../trust/window.mjs';
import { authenticate, decodeEnvelope, observationIdentity } from './receipt.mjs';
import { clockModelFor } from './boots.mjs';

export function registerObservation(journal, policyAt, request, at) {
  const receipt = decodeEnvelope(request);
  const previous = journal.observation(receipt.body.id);
  if (previous) {
    requireThat(previous.body.identity.digest === receipt.digest,
      'observation_conflict', '观察编号已经绑定不同的来件');
    return { duplicate: true, sequence: previous.seq, ...previous.body.summary };
  }
  requireThat(receipt.capturedAt <= at, 'future_observation', '采集时间晚于登记时间');
  requireThat(at - receipt.capturedAt <= 30 * day, 'observation_too_old', '来件超过三十日归档窗口');
  const policy = policyAt(receipt.capturedAt, at);
  const target = authenticate(receipt, policy);
  let clockModel = null;
  let clockBasis = null;
  if (receipt.body.boot) {
    const bootEvent = journal.bootRecord(receipt.body.boot, at);
    requireThat(bootEvent, 'unknown_boot', '观察引用的开机登记不存在');
    requireThat(scopeKey(bootEvent.body.scope) === scopeKey(receipt.body.scope),
      'boot_scope_mismatch', '观察的核验范围与开机登记不一致');
    requireThat(receipt.capturedAt >= bootEvent.body.startedAt,
      'observation_before_boot', '采集时刻早于所挂接开机的启动时间');
    clockModel = clockModelFor(journal, receipt.body.scope, receipt.body.boot, at);
    clockBasis = { kind: 'boot', boot: receipt.body.boot,
      proofCount: clockModel.anchors.length - 1 };
  } else {
    clockModel = declaredClock(receipt.body.clock, receipt.capturedAt);
    clockBasis = { kind: 'declared' };
  }
  const verdict = classify(receipt, target, receipt.capturedAt, clockModel);
  const identity = observationIdentity(receipt);
  const summary = {
    ...identity,
    policy: policy.id,
    recordedAt: iso(at),
    clockBasis,
    verdict,
  };
  const event = journal.append('observation', scopeKey(receipt.body.scope), at, {
    receipt: receipt.raw,
    capturedAt: receipt.capturedAt,
    policyId: policy.id,
    identity,
    clockBasis,
    summary,
  });
  return { duplicate: false, sequence: event.seq, ...summary };
}

export function showObservation(journal, id) {
  const event = journal.observation(id);
  requireThat(event, 'unknown_observation', '没有找到观察记录');
  return { sequence: event.seq, ...event.body.summary };
}

export function selectedEvidence(journal, scope, policyId, instant, known = instant) {
  const records = journal.observationCandidates(scopeKey(scope), instant, known, policyId);
  return records.map((event) => ({
    sequence: event.seq,
    recordedAt: iso(event.at),
    receipt: decodeEnvelope(event.body.receipt),
  }));
}
