import type { CallStatus, Role, Severity } from '../api/types';

export function RoleBadge({ role }: { role: Role }) {
  return <span className={`badge badge-role badge-role-${role.toLowerCase()}`}>{role}</span>;
}

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  return (
    <span className={`badge badge-severity badge-severity-${severity.toLowerCase()}`}>
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: CallStatus | string }) {
  return (
    <span className={`badge badge-status badge-status-${status.toLowerCase()}`}>{status}</span>
  );
}

export function DetectorBadge({ source }: { source: string }) {
  const normalized = source.toLowerCase() === 'deterministic' ? 'deterministic' : 'llm';
  return <span className={`badge badge-detector badge-detector-${normalized}`}>{source}</span>;
}

export function InvariantBadge({ passed }: { passed: boolean }) {
  return (
    <span className={`badge ${passed ? 'badge-pass' : 'badge-fail'}`}>
      {passed ? 'PASSED' : 'FAILED'}
    </span>
  );
}

