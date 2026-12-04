import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  anchors, at, bootRegistration, keyId, observation, policy, reply, scopes,
  signer, time, timeProof,
} from './lab.mjs';

// 长时间断电旧终端的时钟很宽；现场校时单送达后误差可收窄到几秒。
const wideClock = { offsetLowSeconds: -120, offsetHighSeconds: 120, driftPpm: 0 };
const narrowClock = { offsetLowSeconds: -3, offsetHighSeconds: 3 };

const temporary = mkdtempSync(join(tmpdir(), 'market-terminal-boots-'));
const database = join(temporary, 'trust.sqlite');
const west = signer();
const east = signer();

function call(command, request, minute) {
  const run = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning',
    'bin/trust.mjs', '--db', database, '--at', time(minute), command],
  { input: JSON.stringify(request), encoding: 'utf8', timeout: 5000 });
  if (run.status !== 0) throw new Error(`${command}: ${run.stderr || run.error}`);
  return JSON.parse(run.stdout);
}

function bootedObservation(id, bootId, capture, clock) {
  return observation(id, capture, { boot: bootId, clock });
}

try {
  call('initialize', policy(west, east), 0);

  // 第一次开机：登记实际启动与获准校时来源，宽时钟下采集一条观察。
  call('boot-register', bootRegistration('boot-one', 1, { clock: wideClock }), 1);
  call('ingest', west.envelope(bootedObservation('obs-one', 'boot-one', 2, wideClock)), 2);
  const uncertain = call('readiness', { scope: scopes.current }, 3);
  assert.equal(uncertain.kind, 'clock_uncertain');
  const windowBefore = uncertain.usableUntil ?? null;

  // 现场校时单：签署凭证绑定同一次开机与同一来源，证书可用窗口随之收窄。
  call('time-proof', west.proofEnvelope(
    timeProof('proof-one', 'boot-one', 3, { clock: narrowClock })), 4);
  const narrowed = call('readiness', { scope: scopes.current }, 5);
  assert.equal(narrowed.kind, 'safe');
  assert.equal(narrowed.clockBasis.proofCount, 1);

  // 另一终端组也预约了换证，证据独立。
  call('ingest', west.envelope(observation('older-ok', 3, {
    scope: scopes.older,
    reply: reply('legacy-leaf', { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  })), 5);
  call('maintenance-book', {
    id: 'renew-current', operator: 'planner', start: time(30), end: time(50),
    targets: [{ scope: scopes.current, expectedLeaf: keyId('renewed') }],
  }, 6);
  call('maintenance-book', {
    id: 'renew-older', operator: 'planner', start: time(32), end: time(48),
    targets: [{ scope: scopes.older, expectedLeaf: keyId('legacy-renewed') }],
  }, 7);

  // 第二次开机是独立会话；后到的互斥凭证不能覆盖第一份，只让该终端组转为冲突。
  call('boot-register', bootRegistration('boot-two', 10, { clock: wideClock }), 10);
  call('ingest', west.envelope(bootedObservation('obs-two', 'boot-two', 11, wideClock)), 11);
  call('time-proof', west.proofEnvelope(
    timeProof('proof-two-good', 'boot-two', 12, { clock: narrowClock })), 12);
  call('time-proof', west.proofEnvelope(
    timeProof('proof-two-conflict', 'boot-two', 13,
      { clock: { offsetLowSeconds: 90, offsetHighSeconds: 100 } })), 13);
  const conflicted = call('readiness', { scope: scopes.current }, 14);
  assert.equal(conflicted.reason, 'conflicting_time_proofs');

  // 复查换证计划：current 组受影响需要重新安排，older 组仍照原计划。
  const impact = call('maintenance-impact', {}, 15);
  assert.deepEqual(impact.affectedWindowIds, ['renew-current']);
  assert.deepEqual(impact.affectedGroups[0].scope, scopes.current);
  const unaffected = impact.windows.find(({ id }) => id === 'renew-older');
  assert.deepEqual(unaffected.unaffected.map((scope) => scope.profile), ['older']);

  // 历史时刻只看当时收到的东西：补证前的决定仍是 clock_uncertain。
  const historical = call('readiness',
    { scope: scopes.current, reference: time(3), knownAt: time(3) }, 15);
  assert.equal(historical.kind, 'clock_uncertain');
  assert.equal(historical.clockBasis.proofCount, 0);

  const verified = call('verify', {}, 16);
  console.log(JSON.stringify({
    beforeProof: uncertain.kind,
    windowBefore,
    afterProof: narrowed.kind,
    windowAfter: narrowed.usableUntil,
    conflict: conflicted.reason,
    reschedule: impact.affectedWindowIds,
    unaffectedGroups: unaffected.unaffected.map((scope) => scope.profile),
    historicalView: historical.kind,
    verifiedEvents: verified.sequence,
  }));
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
