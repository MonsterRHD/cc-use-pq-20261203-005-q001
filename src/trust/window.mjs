import { iso, minute } from '../contracts/value.mjs';

function errorAt(driftPpm, elapsed) {
  return Math.ceil(elapsed * driftPpm / 1_000_000);
}

function toInstant(value) {
  return typeof value === 'number' ? value : Date.parse(value);
}

// 旧式单锚点时钟：观察自报的偏移区间，参考点为采集时刻。
export function declaredClock(clock, reference) {
  return { kind: 'declared', reference: toInstant(reference), driftPpm: clock.driftPpm,
    offsetLowMs: clock.offsetLowSeconds * 1000, offsetHighMs: clock.offsetHighSeconds * 1000 };
}

// 开机登记与校时凭证共同构成的多锚点时钟。每个锚点声明实际时刻 at 上
// 终端时钟所在的偏移区间；漂移预算沿用开机登记的设备属性。
export function anchoredClock(boot, proofs) {
  const anchors = [
    { at: boot.startedAt, source: boot.source,
      offsetLowMs: boot.clock.offsetLowSeconds * 1000, offsetHighMs: boot.clock.offsetHighSeconds * 1000 },
    ...proofs.map((proof) => ({
      at: proof.correctedAt, source: proof.source,
      offsetLowMs: proof.clock.offsetLowSeconds * 1000, offsetHighMs: proof.clock.offsetHighSeconds * 1000,
    })),
  ];
  return { kind: 'anchored', boot: boot.id, driftPpm: boot.clock.driftPpm, anchors };
}

function anchorBounds(anchor, driftPpm, instant) {
  const drift = errorAt(driftPpm, Math.abs(instant - anchor.at));
  return {
    low: instant + anchor.offsetLowMs - drift,
    high: instant + anchor.offsetHighMs + drift,
  };
}

// 多个锚点在同一实际时刻的区间合并：相交则收窄（补证缩小范围），
// 相斥则保留并集并标记冲突（后到凭证不得覆盖先到凭证）。
export function bounds(model, instant) {
  if (model.kind === 'declared') {
    const drift = errorAt(model.driftPpm, Math.abs(instant - model.reference));
    return {
      low: instant + model.offsetLowMs - drift,
      high: instant + model.offsetHighMs + drift,
      conflict: false,
    };
  }
  let merged = null;
  let conflict = false;
  for (const anchor of model.anchors) {
    const next = anchorBounds(anchor, model.driftPpm, instant);
    if (!merged) {
      merged = next;
    } else if (next.low <= merged.high && next.high >= merged.low) {
      merged = { low: Math.max(merged.low, next.low), high: Math.min(merged.high, next.high) };
    } else {
      conflict = true;
      merged = { low: Math.min(merged.low, next.low), high: Math.max(merged.high, next.high) };
    }
  }
  return { ...merged, conflict };
}

function firstTrue(lower, upper, predicate) {
  let start = lower;
  let end = upper + 1;
  while (start < end) {
    const candidate = start + Math.floor((end - start) / 2);
    if (predicate(candidate)) end = candidate;
    else start = candidate + 1;
  }
  return start;
}

export function forecast(model, capture, validity, profile) {
  const expires = capture + profile.maxEvidenceMinutes * minute;
  const uncertaintyLimit = profile.maxClockUncertaintySeconds * 1000;
  const before = validity.start;
  const after = validity.end;
  const earliest = firstTrue(capture, expires - 1, (time) => bounds(model, time).low >= before);
  const latest = firstTrue(capture, expires - 1, (time) => bounds(model, time).high >= after);
  const uncertainFrom = firstTrue(capture, expires - 1, (time) => {
    const { low, high } = bounds(model, time);
    return (high - low) > uncertaintyLimit;
  });
  const end = Math.min(latest, uncertainFrom, expires);
  const deadline = end === expires ? 'evidence_expiry' :
    end === latest ? 'certificate_expiry' : 'clock_uncertainty';
  return { start: earliest, end, expires, deadline, valid: earliest < end };
}

export function classifyTime(model, capture, validity, profile, at) {
  if (at < capture) return { kind: 'not_observed' };
  if (at >= capture + profile.maxEvidenceMinutes * minute) return { kind: 'evidence_stale' };
  const { low, high, conflict } = bounds(model, at);
  const detail = { terminalEarliest: iso(low), terminalLatest: iso(high) };
  if (conflict) {
    return { kind: 'clock_uncertain', reason: 'conflicting_time_proofs', clockConflict: true, ...detail };
  }
  if (low >= validity.end) return { kind: 'expired', ...detail };
  if (high < validity.start) return { kind: 'not_yet_valid', ...detail };
  if (high - low > profile.maxClockUncertaintySeconds * 1000) {
    return { kind: 'clock_uncertain', reason: 'uncertainty_limit', ...detail };
  }
  if (low < validity.start || high >= validity.end) {
    return { kind: 'clock_uncertain', reason: 'validity_boundary', ...detail };
  }
  const window = forecast(model, capture, validity, profile);
  const remainingMs = window.end - at;
  const minimum = profile.minimumRemainingMinutes * minute;
  return {
    kind: remainingMs < minimum ? 'maintenance_due' : 'safe',
    usableFrom: iso(window.start),
    usableUntil: iso(window.end),
    limitedBy: window.deadline,
    remainingMs,
    ...detail,
  };
}

export function changesInWindow(model, capture, validity, profile) {
  const window = forecast(model, capture, validity, profile);
  const until = window.expires - 1;
  const maxUncertainty = profile.maxClockUncertaintySeconds * 1000;
  const milestones = [
    capture, window.expires,
    firstTrue(capture, until, (time) => bounds(model, time).high >= validity.start),
    firstTrue(capture, until, (time) => bounds(model, time).low >= validity.start),
    firstTrue(capture, until, (time) => bounds(model, time).high >= validity.end),
    firstTrue(capture, until, (time) => bounds(model, time).low >= validity.end),
    firstTrue(capture, until, (time) => {
      const { low, high } = bounds(model, time);
      return high - low > maxUncertainty;
    }),
  ];
  if (window.valid && profile.minimumRemainingMinutes > 0) {
    milestones.push(Math.max(window.start, window.end - profile.minimumRemainingMinutes * minute + 1));
  }
  return milestones;
}
