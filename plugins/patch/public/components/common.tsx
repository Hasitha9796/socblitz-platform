import React, { useCallback, useEffect, useState } from 'react';
import {
  EuiBadge, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiLoadingSpinner, EuiPanel, EuiStat, EuiText, EuiIcon, EuiToolTip, EuiFormRow, EuiRadioGroup, EuiComboBox, EuiSpacer,
  EuiSelect, EuiHealth, EuiProgress,
} from '@elastic/eui';
import { AgentOption, Compliance, COMPLIANCE_COLOR, COMPLIANCE_LABEL, JobTargets, OsFamily, RebootPolicy, RunStatus, Severity, SEVERITY_COLOR, TargetState, Priority, PRIORITY_COLOR, PRIORITY_LABEL } from '../../common';

export const ErrorCallout = ({ error, title = 'Something went wrong' }: { error?: string | null; title?: string }) =>
  error ? <EuiCallOut title={title} color="danger" iconType="alert"><p>{error}</p></EuiCallOut> : null;

export const Loading = ({ text = 'Loading…' }: { text?: string }) => (
  <EuiFlexGroup alignItems="center" gutterSize="s"><EuiFlexItem grow={false}><EuiLoadingSpinner size="m" /></EuiFlexItem><EuiFlexItem grow={false}><EuiText size="s" color="subdued">{text}</EuiText></EuiFlexItem></EuiFlexGroup>
);

export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = [], opts: { intervalMs?: number } = {}) {
  const [data, setData] = useState<T | undefined>();
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(async () => {
    setLoading(true);
    try { setData(await fn()); setError(null); } catch (e: any) { setError(e?.message ?? String(e)); } finally { setLoading(false); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    reload();
    if (opts.intervalMs) { const t = setInterval(reload, opts.intervalMs); return () => clearInterval(t); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reload]);
  return { data, error, loading, reload, setData };
}

export const StatPanel = ({ title, value, color, onClick, sub }: { title: string; value: React.ReactNode; color?: string; onClick?: () => void; sub?: React.ReactNode }) => (
  <EuiFlexItem>
    <EuiPanel paddingSize="m" hasShadow={false} hasBorder onClick={onClick} style={onClick ? { cursor: 'pointer' } : undefined}>
      <EuiStat title={value} description={title} titleColor={color as any} titleSize="m" />
      {sub && <EuiText size="xs" color="subdued">{sub}</EuiText>}
    </EuiPanel>
  </EuiFlexItem>
);

const dark = (sev: string) => sev === 'Medium' || sev === 'High' || sev === 'at_risk';
export const SevBadge = ({ severity, count }: { severity: Severity; count?: number }) => (
  <EuiBadge color={SEVERITY_COLOR[severity]} style={{ color: dark(severity) ? '#000' : undefined }}>{count !== undefined ? `${count} ` : ''}{severity === 'Untriaged' ? 'untriaged' : severity}</EuiBadge>
);
export const ComplianceBadge = ({ compliance }: { compliance: Compliance }) => (
  <EuiBadge color={COMPLIANCE_COLOR[compliance]} style={{ color: dark(compliance) ? '#000' : undefined }}>{COMPLIANCE_LABEL[compliance]}</EuiBadge>
);
/** 0-100 compliance score as a coloured bar with the number. */
export const ScoreBar = ({ score, compliance }: { score: number; compliance: Compliance }) => (
  <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
    <EuiFlexItem grow={false} style={{ width: 34, textAlign: 'right' }}><strong>{compliance === 'unknown' ? '—' : score}</strong></EuiFlexItem>
    <EuiFlexItem>
      <div style={{ background: 'rgba(128,128,128,0.15)', borderRadius: 3, height: 8, width: '100%', minWidth: 60 }}>
        <div style={{ background: COMPLIANCE_COLOR[compliance], borderRadius: 3, height: 8, width: `${compliance === 'unknown' ? 0 : Math.max(2, score)}%` }} />
      </div>
    </EuiFlexItem>
  </EuiFlexGroup>
);

export const OsIcon = ({ os, name }: { os: OsFamily; name?: string }) => (
  <EuiToolTip content={name ?? os}><EuiIcon type={os === 'windows' ? 'logoWindows' : os === 'darwin' ? 'logoApple' : os === 'linux' ? 'compute' : 'questionInCircle'} /></EuiToolTip>
);

export const RunStatusBadge = ({ status }: { status: RunStatus }) => (
  <EuiBadge color={status === 'success' ? 'success' : status === 'running' ? 'primary' : status === 'partial' ? 'warning' : status === 'cancelled' ? 'hollow' : 'danger'}>{status}</EuiBadge>
);
export const TargetStateHealth = ({ state }: { state: TargetState }) => (
  <EuiHealth color={state === 'success' ? 'success' : state === 'running' ? 'primary' : state === 'pending' ? 'subdued' : state === 'skipped' ? 'warning' : 'danger'}>{state}</EuiHealth>
);

export const ago = (iso?: string) => {
  if (!iso) return '—';
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};
export const inFuture = (iso?: string) => (iso ? ago(iso).replace(' ago', '') : '—');
export const fmtTs = (iso?: string) => (iso ? new Date(iso).toLocaleString() : '—');
export const fmtDate = (iso?: string) => (iso ? new Date(iso).toLocaleDateString() : '—');
export const daysSince = (iso?: string) => (iso ? Math.floor((Date.now() - Date.parse(iso)) / 86400000) : undefined);
export const fmtBytes = (n?: number) => (!n ? '—' : n > 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n > 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.round(n / 1e3)} kB`);

/** Pick a run's targets: specific agents, whole groups, or the entire fleet. */
export const TargetPicker = ({ value, onChange, agents, groups }: { value: JobTargets; onChange: (t: JobTargets) => void; agents: AgentOption[]; groups: Array<{ name: string; count: number }> }) => {
  const agentOpts = agents.map((a) => ({ label: `${a.name} (${a.id}${a.status !== 'online' ? `, ${a.status}` : ''})`, value: a.id }));
  const groupOpts = groups.map((g) => ({ label: `${g.name} (${g.count})`, value: g.name }));
  return (
    <>
      <EuiRadioGroup idSelected={value.mode} onChange={(id) => onChange({ ...value, mode: id as JobTargets['mode'] })}
        options={[{ id: 'agents', label: 'Specific hosts' }, { id: 'groups', label: 'Agent groups' }, { id: 'all', label: 'Every enrolled host' }]} />
      <EuiSpacer size="s" />
      {value.mode === 'agents' ? (
        <EuiFormRow label="Hosts" fullWidth>
          <EuiComboBox fullWidth options={agentOpts} selectedOptions={agentOpts.filter((o) => value.agents.includes(o.value!))} onChange={(sel) => onChange({ ...value, agents: sel.map((s) => s.value as string) })} placeholder="Choose hosts" />
        </EuiFormRow>
      ) : value.mode === 'groups' ? (
        <EuiFormRow label="Groups" fullWidth>
          <EuiComboBox fullWidth options={groupOpts} selectedOptions={groupOpts.filter((o) => value.groups.includes(o.value!))} onChange={(sel) => onChange({ ...value, groups: sel.map((s) => s.value as string) })} placeholder="Choose groups" />
        </EuiFormRow>
      ) : (
        <EuiText size="s" color="subdued">Every enrolled agent that has a SocBlitz Forensics client online.</EuiText>
      )}
    </>
  );
};

export const REBOOT_OPTIONS: Array<{ value: RebootPolicy; text: string }> = [
  { value: 'if_required', text: 'Reboot if the update requires it' },
  { value: 'never', text: 'Never reboot (leave it pending)' },
  { value: 'always', text: 'Always reboot afterwards' },
];
export const RebootSelect = ({ value, onChange }: { value: RebootPolicy; onChange: (v: RebootPolicy) => void }) => (
  <EuiSelect options={REBOOT_OPTIONS} value={value} onChange={(e) => onChange(e.target.value as RebootPolicy)} />
);

export const RunProgress = ({ done, total }: { done: number; total: number }) => (
  <div style={{ minWidth: 120 }}><EuiProgress value={done} max={Math.max(1, total)} size="s" color="primary" /><EuiText size="xs" color="subdued">{done}/{total}</EuiText></div>
);

export const PriorityBadge = ({ priority, count }: { priority?: Priority; count?: number }) =>
  priority ? <EuiToolTip content={PRIORITY_LABEL[priority]}><EuiBadge color={PRIORITY_COLOR[priority]} style={{ color: priority === 'P3' ? '#000' : undefined }}>{count !== undefined ? `${count} ` : ''}{priority}</EuiBadge></EuiToolTip> : <EuiText size="xs" color="subdued">—</EuiText>;

export const KevBadge = ({ ransomware, due }: { ransomware?: boolean; due?: string }) => (
  <EuiToolTip content={`CISA Known Exploited Vulnerability — exploited in the wild${ransomware ? ', used by ransomware' : ''}${due ? `. CISA due date ${new Date(due).toLocaleDateString()}` : ''}`}>
    <EuiBadge color="#9b1c1c" iconType={ransomware ? 'bug' : 'alert'}>KEV</EuiBadge>
  </EuiToolTip>
);

export const fmtEpss = (epss?: number) => (typeof epss === 'number' ? `${(100 * epss).toFixed(epss >= 0.1 ? 0 : epss >= 0.01 ? 1 : 2)}%` : '—');

/** 0-100 (CVE) or 0-1000 (host) risk as a coloured number. */
export const RiskValue = ({ risk, max = 100, factors }: { risk?: number; max?: number; factors?: string[] }) => {
  if (risk === undefined) return <EuiText size="xs" color="subdued">—</EuiText>;
  const r = risk / max;
  const color = r >= 0.8 ? '#bd271e' : r >= 0.65 ? '#e7664c' : r >= 0.45 ? '#b9a33a' : '#69707d';
  const v = <strong style={{ color }}>{risk}</strong>;
  return factors?.length ? <EuiToolTip content={<div>{factors.map((f, i) => <div key={i}>{f}</div>)}</div>}><span>{v}</span></EuiToolTip> : v;
};

export const CRITICALITY_LABEL: Record<number, string> = { 1: '1 · minimal', 2: '2 · low', 3: '3 · standard', 4: '4 · high', 5: '5 · crown jewel' };

/** Trigger a browser download of a URL (same-origin, uses the session cookie). */
export const download = (url: string) => { const a = document.createElement('a'); a.href = url; a.rel = 'noopener'; document.body.appendChild(a); a.click(); a.remove(); };
