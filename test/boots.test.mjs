import assert from 'node:assert/strict';
import test from 'node:test';
import { TerminalTrust } from '../src/application.mjs';
import {
  anchors, at, bootRegistration, keyId, observation, policy, reply, scopes,
  signer, time, timeProof,
} from '../examples/lab.mjs';

function fixture(t) {
  const app = new TerminalTrust(':memory:');
  t.after(() => app.close());
  const west = signer();
  const east = signer();
  const initial = policy(west, east);
  const command = (operation, request, minute) => app.execute(operation, request, at(minute));
  const ingest = (body, received, observer = west) => command('ingest', observer.envelope(body), received);
  command('initialize', initial, 0);
  return { command, ingest, west, east, initial };
}

// 让时钟不确定区间在 60 秒上限附近波动，便于用补证改变 readiness。
const wideClock = { offsetLowSeconds: -90, offsetHighSeconds: 90, driftPpm: 0 };
const narrowClock = { offsetLowSeconds: -2, offsetHighSeconds: 2 };

function bootedObservation(id, bootId, capture, clock = wideClock, options = {}) {
  return observation(id, capture, { boot: bootId, clock, ...options });
}

test('boot registration records an actual start and the approved time source', (t) => {
  const env = fixture(t);
  const registered = env.command('boot-register', bootRegistration('boot-a', 1), 2);
  assert.equal(registered.source, 'field-ticket');
  assert.equal(registered.startedAt, time(1));
  const view = env.command('boot', { id: 'boot-a' }, 3);
  assert.deepEqual(view.proofs, []);
  assert.throws(() => env.command('boot-register', bootRegistration('boot-a', 1), 3), { code: 'boot_exists' });
  assert.throws(() => env.command('boot', { id: 'missing' }, 3), { code: 'unknown_boot' });
});

test('a valid time proof narrows the certificate window for the same boot', (t) => {
  const env = fixture(t);
  env.command('boot-register', bootRegistration('boot-a', 1, { clock: wideClock }), 1);
  env.ingest(bootedObservation('obs-a', 'boot-a', 2), 2);
  const before = env.command('readiness', { scope: scopes.current }, 3);
  assert.equal(before.kind, 'clock_uncertain');
  assert.equal(before.clockBasis.boot, 'boot-a');
  assert.equal(before.clockBasis.proofCount, 0);
  env.command('time-proof', env.west.proofEnvelope(
    timeProof('proof-a', 'boot-a', 2, { clock: narrowClock })), 4);
  const after = env.command('readiness', { scope: scopes.current }, 5);
  assert.equal(after.kind, 'safe');
  assert.equal(after.clockBasis.proofCount, 1);
  assert.ok(after.usableUntil > before.terminalLatest);
  const boot = env.command('boot', { id: 'boot-a' }, 5);
  assert.deepEqual(boot.proofs.map(({ id }) => id), ['proof-a']);
});

test('updating the clock directly cannot explain a prior boot session', (t) => {
  const env = fixture(t);
  env.command('boot-register', bootRegistration('boot-a', 1, { clock: wideClock }), 1);
  env.ingest(bootedObservation('obs-a', 'boot-a', 2), 2);
  // 采集时刻早于开机启动的观察不能挂接到该开机。
  assert.throws(() => env.ingest(bootedObservation('orphan', 'boot-a', 0), 3),
    { code: 'observation_before_boot' });
  // 第二次开机是独立会话，凭证挂在 boot-b 上不能回过去解释 boot-a 的观察。
  env.command('boot-register', bootRegistration('boot-b', 6, { clock: wideClock }), 6);
  env.command('time-proof', env.west.proofEnvelope(
    timeProof('proof-b', 'boot-b', 7, { clock: narrowClock })), 8);
  const firstSession = env.command('readiness', { scope: scopes.current }, 9);
  assert.equal(firstSession.kind, 'clock_uncertain');
  assert.equal(firstSession.capturedAt, time(2));
  env.ingest(bootedObservation('obs-b', 'boot-b', 9), 9);
  const secondSession = env.command('readiness', { scope: scopes.current }, 10);
  assert.equal(secondSession.kind, 'safe');
  assert.equal(secondSession.clockBasis.boot, 'boot-b');
});

test('historical queries only use proofs already received, and later proofs never override conflicts', (t) => {
  const env = fixture(t);
  env.command('boot-register', bootRegistration('boot-a', 1, { clock: wideClock }), 1);
  env.ingest(bootedObservation('obs-a', 'boot-a', 2), 2);
  env.command('time-proof', env.west.proofEnvelope(
    timeProof('proof-a', 'boot-a', 3, { clock: narrowClock })), 4);
  // 以第 3 分钟为参考时刻，凭证尚未入账，当时的决定仍按开机宽区间。
  const then = env.command('readiness', { scope: scopes.current, reference: time(3), knownAt: time(3) }, 10);
  assert.equal(then.kind, 'clock_uncertain');
  assert.equal(then.clockBasis.proofCount, 0);
  const now = env.command('readiness', { scope: scopes.current, reference: time(5) }, 10);
  assert.equal(now.kind, 'safe');
  assert.equal(now.clockBasis.proofCount, 1);
  // 后到的第二份凭证给出互斥区间：不能覆盖第一份，按并集标记冲突。
  env.command('time-proof', env.west.proofEnvelope(
    timeProof('proof-conflict', 'boot-a', 5,
      { clock: { offsetLowSeconds: 60, offsetHighSeconds: 70 } })), 6);
  const conflicted = env.command('readiness', { scope: scopes.current }, 7);
  assert.equal(conflicted.kind, 'clock_uncertain');
  assert.equal(conflicted.reason, 'conflicting_time_proofs');
  assert.equal(conflicted.clockConflict, true);
  assert.equal(conflicted.clockBasis.proofCount, 2);
  // 再交一份与第一份相容的小误差凭证，冲突依然存在。
  env.command('time-proof', env.west.proofEnvelope(
    timeProof('proof-c', 'boot-a', 6, { clock: { offsetLowSeconds: -1, offsetHighSeconds: 1 } })), 7);
  const stillConflicted = env.command('readiness', { scope: scopes.current }, 8);
  assert.equal(stillConflicted.reason, 'conflicting_time_proofs');
  assert.equal(stillConflicted.clockBasis.proofCount, 3);
});

test('proof envelopes reject the wrong source, scope, signature context and unknown boot', (t) => {
  const env = fixture(t);
  env.command('boot-register', bootRegistration('boot-a', 1, { clock: wideClock }), 1);
  assert.throws(() => env.command('time-proof', env.west.proofEnvelope(
    timeProof('p1', 'boot-a', 2, { source: 'phone-gps' })), 2), { code: 'proof_source_mismatch' });
  assert.throws(() => env.command('time-proof', env.west.proofEnvelope(
    timeProof('p2', 'boot-a', 2, { scope: scopes.older })), 2), { code: 'proof_scope_mismatch' });
  assert.throws(() => env.command('time-proof', env.west.proofEnvelope(
    timeProof('p3', 'ghost', 2)), 2), { code: 'unknown_boot' });
  // 观察签名上下文不能充当校时凭证。
  assert.throws(() => env.command('time-proof', env.west.envelope(
    timeProof('p4', 'boot-a', 2)), 2), { code: 'invalid_signature' });
  // 东侧采集方对西侧站点没有许可（东侧密钥有效签名，卡在站点授权）。
  assert.throws(() => env.command('time-proof', env.east.proofEnvelope(
    timeProof('p5', 'boot-a', 2, { observer: 'desk-east' })), 2), { code: 'untrusted_observer' });
  // 凭证时刻早于开机。
  assert.throws(() => env.command('time-proof', env.west.proofEnvelope(
    timeProof('p6', 'boot-a', 0)), 2), { code: 'proof_before_boot' });
});

test('proof retransmission is idempotent and a reused id with another body conflicts', (t) => {
  const env = fixture(t);
  env.command('boot-register', bootRegistration('boot-a', 1, { clock: wideClock }), 1);
  const envelope = env.west.proofEnvelope(timeProof('proof-a', 'boot-a', 2, { clock: narrowClock }));
  const first = env.command('time-proof', envelope, 3);
  const again = env.command('time-proof', envelope, 5);
  assert.equal(again.duplicate, true);
  assert.equal(again.sequence, first.sequence);
  const altered = env.west.proofEnvelope(
    timeProof('proof-a', 'boot-a', 2, { clock: { offsetLowSeconds: -5, offsetHighSeconds: 5 } }));
  assert.throws(() => env.command('time-proof', altered, 6), { code: 'proof_conflict' });
});

function schedule(id, scope = scopes.current, leaf = 'renewed') {
  return {
    id, operator: 'planner', start: time(30), end: time(50),
    targets: [{ scope, expectedLeaf: keyId(leaf) }],
  };
}

test('maintenance-impact lists only groups whose evidence no longer reaches the window end', (t) => {
  const env = fixture(t);
  env.command('boot-register', bootRegistration('boot-a', 1, { clock: wideClock }), 1);
  env.ingest(bootedObservation('obs-a', 'boot-a', 2), 2);
  env.command('time-proof', env.west.proofEnvelope(
    timeProof('proof-a', 'boot-a', 2, { clock: narrowClock })), 3);
  env.command('maintenance-book', schedule('window-a'), 4);
  // 另一个终端组的预约使用独立证据，不受影响。
  env.ingest(observation('older-ok', 3, {
    scope: scopes.older,
    reply: reply('legacy-leaf', { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  }), 5);
  env.command('maintenance-book', {
    id: 'window-b', operator: 'planner', start: time(31), end: time(45),
    targets: [{ scope: scopes.older, expectedLeaf: keyId('legacy-renewed') }],
  }, 6);
  const healthy = env.command('maintenance-impact', {}, 7);
  assert.deepEqual(healthy.affectedWindowIds, []);
  assert.equal(healthy.windows.length, 2);
  // 互斥凭证使 current 组失去安全依据；older 组仍照原计划。
  env.command('time-proof', env.west.proofEnvelope(
    timeProof('proof-bad', 'boot-a', 5,
      { clock: { offsetLowSeconds: 60, offsetHighSeconds: 70 } })), 8);
  const impact = env.command('maintenance-impact', {}, 9);
  assert.deepEqual(impact.affectedWindowIds, ['window-a']);
  const group = impact.affectedGroups[0];
  assert.deepEqual(group.scope, scopes.current);
  assert.equal(group.reasons.includes('unsafe_baseline'), true);
  const windowA = impact.windows.find(({ id }) => id === 'window-a');
  assert.equal(windowA.affected.length, 1);
  assert.deepEqual(windowA.unaffected, []);
  const windowB = impact.windows.find(({ id }) => id === 'window-b');
  assert.deepEqual(windowB.unaffected.map((scope) => scope.profile), ['older']);
  // 筛选与单窗口查询。
  const filtered = env.command('maintenance-impact', { profile: 'older' }, 9);
  assert.deepEqual(filtered.affectedWindowIds, []);
  const one = env.command('maintenance-impact', { id: 'window-a' }, 9);
  assert.equal(one.windows.length, 1);
  assert.throws(() => env.command('maintenance-impact', { id: 'unknown' }, 9), { code: 'unknown_window' });
});

test('boots and proofs are auditable and survive an in-memory replay', (t) => {
  const env = fixture(t);
  env.command('boot-register', bootRegistration('boot-a', 1, { clock: wideClock }), 1);
  env.ingest(bootedObservation('obs-a', 'boot-a', 2), 2);
  env.command('time-proof', env.west.proofEnvelope(
    timeProof('proof-a', 'boot-a', 2, { clock: narrowClock })), 3);
  const head = env.command('verify', {}, 4);
  assert.equal(head.sequence, 4);
  const page = env.command('audit', { after: 0, limit: 10 }, 4);
  assert.deepEqual(page.items.map(({ kind }) => kind),
    ['policy', 'boot', 'observation', 'time-proof']);
  const proofEvent = page.items.find(({ kind }) => kind === 'time-proof');
  assert.equal(proofEvent.outcome.boot, 'boot-a');
  assert.equal(proofEvent.outcome.source, 'field-ticket');
  const ready = env.command('readiness', { scope: scopes.current }, 4);
  assert.equal(ready.kind, 'safe');
});
