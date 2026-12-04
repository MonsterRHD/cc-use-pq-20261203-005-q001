import { identifier, iso, record, requireThat, utc } from '../contracts/value.mjs';
import { usable } from '../trust/assessment.mjs';
import { binding, scopeKey } from '../trust/policy.mjs';
import { activePolicy } from './policy-review.mjs';
import { evaluate } from './readiness.mjs';
import { openReservations } from '../store/work-ledger.mjs';

// 补证改变时钟范围后，复查所有尚未关闭的预约：只有仍由当前证据撑到窗口
// 结束的终端组可以照常进行，其余组连同原因返回给维护人员重新排期。
export function maintenanceImpact(journal, request, at) {
  record(request, 'maintenance-impact', [], ['id', 'site', 'service', 'profile']);
  const active = activePolicy(journal, at, at);
  const reservations = openReservations(journal, at);
  const wanted = request.id ? identifier(request.id, 'maintenance-impact.id') : null;
  const windows = [];
  for (const entry of reservations) {
    if (wanted && entry.subject !== wanted) continue;
    const targets = entry.body.request.targets.map(({ scope, expectedLeaf }) => {
      const reasons = [];
      let readiness = null;
      if (!binding(active, scope)) {
        reasons.push('scope_removed');
      } else {
        readiness = evaluate(journal, active, scope, at);
        if (!usable(readiness.kind)) reasons.push('unsafe_baseline');
        if (readiness.usableUntil && utc(readiness.usableUntil) < entry.body.end) {
          reasons.push('evidence_expires_during_window');
        }
      }
      return {
        scope, expectedLeaf,
        compatibility: readiness?.kind ?? null,
        evidence: readiness?.evidenceIds ?? [],
        usableUntil: readiness?.usableUntil ?? null,
        reasons,
      };
    }).filter(({ scope }) => {
      if (request.site && scope.site !== request.site) return false;
      if (request.service && scope.service !== request.service) return false;
      if (request.profile && scope.profile !== request.profile) return false;
      return true;
    }).sort((left, right) => scopeKey(left.scope).localeCompare(scopeKey(right.scope)));
    windows.push({
      id: entry.subject,
      start: iso(entry.body.start),
      end: iso(entry.body.end),
      affected: targets.filter((target) => target.reasons.length > 0),
      unaffected: targets.filter((target) => target.reasons.length === 0).map(({ scope }) => scope),
      targets,
    });
  }
  requireThat(!wanted || windows.length, 'unknown_window', '没有找到仍开放的维护预约');
  const affectedWindows = windows.filter((window) => window.affected.length > 0);
  return {
    at: iso(at),
    policy: active.id,
    affectedGroups: affectedWindows.flatMap((window) =>
      window.affected.map((target) => ({ window: window.id, ...target }))),
    affectedWindowIds: affectedWindows.map((window) => window.id),
    windows,
  };
}
