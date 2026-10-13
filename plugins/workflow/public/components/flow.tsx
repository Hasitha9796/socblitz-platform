/*
 * The visual flow: a vertical chain of step cards joined by connectors,
 * branching side-by-side for If/else and Approval. The same component renders
 * the editor (insert / move / duplicate / delete), template previews (read
 * only) and run results (each card shows what happened).
 */
import React, { useState } from 'react';
import {
  EuiBadge, EuiButtonIcon, EuiFlexGroup, EuiFlexItem, EuiIcon, EuiPopover, EuiText, EuiToolTip, EuiPanel, EuiListGroup, EuiListGroupItem, EuiTitle, EuiSpacer, EuiFieldSearch, EuiTextColor,
} from '@elastic/eui';
import {
  AlertTrigger, CATEGORIES, CATEGORY_COLOR, ConditionRule, CONDITION_OPS, defaultParams, Step, StepResult, StepType, STEP_SPEC, STEP_SPECS, walkSteps,
} from '../../common';
import { STEP_STATUS_COLOR, StepStatusHealth } from './common';

// ------------------------------------------------------------ tree editing (pure)

export type Branch = 'then' | 'else';
export interface InsertAt { owner?: string; branch?: Branch; index: number }

const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x));

function listFor(steps: Step[], owner?: string, branch?: Branch): Step[] | undefined {
  if (!owner) return steps;
  let found: Step[] | undefined;
  walkSteps(steps, (s) => { if (s.id === owner) { s[branch ?? 'then'] = s[branch ?? 'then'] ?? []; found = s[branch ?? 'then']; } });
  return found;
}
function locate(steps: Step[], id: string): { list: Step[]; index: number } | undefined {
  const scan = (list: Step[]): { list: Step[]; index: number } | undefined => {
    for (let i = 0; i < list.length; i++) {
      if (list[i].id === id) return { list, index: i };
      for (const b of ['then', 'else'] as const) {
        const r = list[i][b] ? scan(list[i][b]!) : undefined;
        if (r) return r;
      }
    }
    return undefined;
  };
  return scan(steps);
}

export function allIds(steps: Step[]): Set<string> {
  const ids = new Set<string>();
  walkSteps(steps, (s) => ids.add(s.id));
  return ids;
}
export function uniqueId(steps: Step[], base: string): string {
  const ids = allIds(steps);
  const b = base.replace(/[^a-z0-9_]/g, '_').replace(/^[^a-z]+/, '').slice(0, 30) || 'step';
  if (!ids.has(b)) return b;
  for (let i = 2; ; i++) if (!ids.has(`${b}_${i}`)) return `${b}_${i}`;
}

export function newStep(steps: Step[], type: StepType): Step {
  const spec = STEP_SPEC[type];
  const base = type.split('.').pop()!;
  const s: Step = { id: uniqueId(steps, base), type, name: spec.label, params: defaultParams(type) };
  if (spec.branches) { s.then = []; s.else = []; }
  return s;
}

export const ops = {
  insert(steps: Step[], at: InsertAt, step: Step): Step[] {
    const next = clone(steps);
    listFor(next, at.owner, at.branch)!.splice(at.index, 0, step);
    return next;
  },
  replace(steps: Step[], step: Step, oldId = step.id): Step[] {
    const next = clone(steps);
    const loc = locate(next, oldId);
    if (loc) loc.list[loc.index] = { ...step, then: step.then ?? loc.list[loc.index].then, else: step.else ?? loc.list[loc.index].else };
    return next;
  },
  remove(steps: Step[], id: string): Step[] {
    const next = clone(steps);
    const loc = locate(next, id);
    if (loc) loc.list.splice(loc.index, 1);
    return next;
  },
  move(steps: Step[], id: string, delta: -1 | 1): Step[] {
    const next = clone(steps);
    const loc = locate(next, id);
    if (!loc) return steps;
    const j = loc.index + delta;
    if (j < 0 || j >= loc.list.length) return steps;
    [loc.list[loc.index], loc.list[j]] = [loc.list[j], loc.list[loc.index]];
    return next;
  },
  duplicate(steps: Step[], id: string): Step[] {
    const next = clone(steps);
    const loc = locate(next, id);
    if (!loc) return steps;
    const copy = clone(loc.list[loc.index]);
    const taken = allIds(next);
    walkSteps([copy], (s) => {
      let n = 2;
      while (taken.has(`${s.id}_${n}`)) n++;
      s.id = `${s.id}_${n}`.slice(0, 41);
      taken.add(s.id);
    });
    loc.list.splice(loc.index + 1, 0, copy);
    return next;
  },
};

// ------------------------------------------------------------ one-line summaries

const short = (s: any, n = 60) => { const t = String(s ?? ''); return t.length > n ? `${t.slice(0, n - 1)}…` : t; };
const opText = (op: string) => CONDITION_OPS.find((o) => o.value === op)?.text ?? op;

export function stepSummary(s: Step): string {
  const p = s.params ?? {};
  switch (s.type) {
    case 'condition': return ((p.rules ?? []) as ConditionRule[]).map((r) => `${short(r.left, 34)} ${opText(r.op)} ${short(r.right ?? '', 24)}`).join(p.match === 'any' ? '  OR  ' : '  AND  ') || 'always yes';
    case 'approval': return `${short(p.message, 70)} · ${p.timeout_min ?? 30} min → ${p.on_timeout === 'approve' ? 'approve' : 'reject'}`;
    case 'wait': return `${p.seconds ?? 60} s`;
    case 'set': return `vars.${p.name} = ${short(p.value, 40)}`;
    case 'stop': return `outcome: ${p.outcome}`;
    case 'contain.block_ip': return `${short(p.ip, 40)} · ${p.scope === 'all' ? 'all agents' : p.scope === 'agents' ? short(p.agents, 30) : 'alerting agent'} · ${p.timeout_s ? `${Math.round(p.timeout_s / 60)} min` : 'permanent'}`;
    case 'contain.disable_account': return `${short(p.user, 40)} on ${short(p.agent, 24)}`;
    case 'contain.isolate_host': case 'contain.release_host': return short(p.agent, 50);
    case 'contain.collect_triage': return `${p.preset} on ${short(p.agent, 30)}`;
    case 'contain.active_response': return `${p.command} on ${short(p.agent, 30)}`;
    case 'case.create': return `${p.priority} · ${p.severity} · ${p.category}${p.dedupe_key ? ' · deduped' : ''}`;
    case 'case.comment': return short(p.content, 70);
    case 'case.observables': return `${String(p.items ?? '').split('\n').filter(Boolean).length} observable(s)`;
    case 'case.status': return `→ ${p.status}`;
    case 'notify.slack': case 'notify.teams': return short(p.message, 70);
    case 'notify.webhook': return short(p.url, 60);
    case 'ueba.watchlist': return `${p.entity_type} ${short(p.entity, 40)}`;
    case 'wazuh.event': return `${p.kind} (${p.level_hint})`;
    case 'enrich.alert_history': return `${p.field} = ${short(p.value, 36)} · ${p.window}`;
    case 'enrich.ueba': return `${p.entity_type} ${short(p.entity, 40)}`;
    case 'enrich.agent': return short(p.agent, 50);
    case 'enrich.geoip': return short(p.ip, 50);
    case 'enrich.threat_intel': return `${p.indicator_type} ${short(p.indicator, 40)}`;
    default: return '';
  }
}

export function triggerSummary(t: AlertTrigger): string {
  const parts: string[] = [];
  if (t.rule_ids?.length) parts.push(`rule ${t.rule_ids.slice(0, 6).join(', ')}${t.rule_ids.length > 6 ? ` +${t.rule_ids.length - 6}` : ''}`);
  if (t.groups?.length) parts.push(`group ${t.groups.join(', ')}`);
  if (t.min_level) parts.push(`level ≥ ${t.min_level}`);
  if (t.query) parts.push(`query "${short(t.query, 40)}"`);
  return parts.join(' · ') || 'level ≥ 12 (nothing set)';
}

// ------------------------------------------------------------ rendering

const Connector = ({ h = 18 }: { h?: number }) => (
  <div style={{ display: 'flex', justifyContent: 'center' }}><div style={{ width: 2, height: h, background: 'rgba(128,128,128,0.45)' }} /></div>
);

/** The step palette: grouped by category, searchable. */
export const StepPalette = ({ onPick }: { onPick: (t: StepType) => void }) => {
  const [q, setQ] = useState('');
  const match = (t: string) => t.toLowerCase().includes(q.toLowerCase());
  return (
    <div style={{ width: 420, maxHeight: 460, overflowY: 'auto' }}>
      <EuiFieldSearch compressed fullWidth placeholder="Search steps" value={q} onChange={(e) => setQ(e.target.value)} autoFocus />
      <EuiSpacer size="s" />
      {CATEGORIES.map((cat) => {
        const items = STEP_SPECS.filter((s) => s.category === cat && (match(s.label) || match(s.description)));
        if (!items.length) return null;
        return (
          <div key={cat}>
            <EuiTitle size="xxxs"><h4 style={{ color: CATEGORY_COLOR[cat] }}>{cat}</h4></EuiTitle>
            <EuiListGroup flush gutterSize="none">
              {items.map((s) => (
                <EuiListGroupItem key={s.type} size="s" iconType={s.icon} onClick={() => onPick(s.type)}
                  label={<span><strong>{s.label}</strong>{s.effect === 'contain' && <EuiBadge color="hollow" style={{ marginLeft: 6 }}>containment</EuiBadge>}<br /><EuiTextColor color="subdued"><small>{s.description}</small></EuiTextColor></span>} />
              ))}
            </EuiListGroup>
            <EuiSpacer size="s" />
          </div>
        );
      })}
    </div>
  );
};

const AddButton = ({ at, onInsert }: { at: InsertAt; onInsert: (at: InsertAt, t: StepType) => void }) => {
  const [open, setOpen] = useState(false);
  return (
    <div style={{ display: 'flex', justifyContent: 'center' }}>
      <EuiPopover
        isOpen={open}
        closePopover={() => setOpen(false)}
        anchorPosition="rightCenter"
        panelPaddingSize="s"
        button={<EuiToolTip content="Add a step here"><EuiButtonIcon iconType="plusInCircleFilled" aria-label="Add step" onClick={() => setOpen(!open)} display="base" size="xs" /></EuiToolTip>}
      >
        <StepPalette onPick={(t) => { setOpen(false); onInsert(at, t); }} />
      </EuiPopover>
    </div>
  );
};

export interface FlowProps {
  steps: Step[];
  mode: 'edit' | 'view' | 'run';
  results?: StepResult[];
  selectedId?: string;
  onSelect?: (s: Step) => void;
  onChange?: (steps: Step[]) => void;
  /** run mode: the step currently waiting (highlighted). */
  activeId?: string;
}

const StepCard = ({ step, props, index, count }: { step: Step; props: FlowProps; index: number; count: number }) => {
  const spec = STEP_SPEC[step.type];
  const color = spec ? CATEGORY_COLOR[spec.category] : '#98A2B3';
  const res = props.results?.find((r) => r.step_id === step.id);
  const notReached = props.mode === 'run' && !res;
  const selected = props.selectedId === step.id;
  const active = props.activeId === step.id;
  const edit = props.mode === 'edit';
  const border = res ? STEP_STATUS_COLOR[res.status] : color;
  return (
    <EuiPanel
      paddingSize="s"
      hasShadow={selected || active}
      hasBorder
      onClick={props.onSelect ? () => props.onSelect!(step) : undefined}
      style={{
        borderLeft: `4px solid ${border}`,
        cursor: props.onSelect ? 'pointer' : undefined,
        opacity: notReached ? 0.45 : 1,
        outline: selected ? `2px solid ${color}` : active ? '2px solid #D6BF57' : undefined,
        maxWidth: 520, margin: '0 auto', width: '100%',
      }}
    >
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem grow={false}><EuiIcon type={spec?.icon ?? 'questionInCircle'} color={color} size="m" /></EuiFlexItem>
        <EuiFlexItem style={{ minWidth: 0 }}>
          <EuiText size="s" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
            <strong>{step.name || spec?.label}</strong>{' '}
            <EuiTextColor color="subdued"><small>{spec?.category} · {step.id}</small></EuiTextColor>
          </EuiText>
          <EuiText size="xs" color="subdued" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
            {res?.summary ?? stepSummary(step)}
          </EuiText>
        </EuiFlexItem>
        {spec?.effect === 'contain' && !res && <EuiFlexItem grow={false}><EuiToolTip content="Changes an endpoint or the network. In SIMULATE mode it is only logged."><EuiBadge color="danger" iconType="bolt">contain</EuiBadge></EuiToolTip></EuiFlexItem>}
        {step.continue_on_error && !res && <EuiFlexItem grow={false}><EuiToolTip content="A failure here does not stop the run"><EuiIcon type="arrowRight" color="subdued" /></EuiToolTip></EuiFlexItem>}
        {res && <EuiFlexItem grow={false}><StepStatusHealth status={res.status} /></EuiFlexItem>}
        {edit && (
          <EuiFlexItem grow={false} onClick={(e: React.MouseEvent) => e.stopPropagation()}>
            <EuiFlexGroup gutterSize="none" responsive={false}>
              <EuiButtonIcon iconType="sortUp" aria-label="Move up" isDisabled={index === 0} onClick={() => props.onChange!(ops.move(props.steps, step.id, -1))} />
              <EuiButtonIcon iconType="sortDown" aria-label="Move down" isDisabled={index === count - 1} onClick={() => props.onChange!(ops.move(props.steps, step.id, 1))} />
              <EuiButtonIcon iconType="copy" aria-label="Duplicate" onClick={() => props.onChange!(ops.duplicate(props.steps, step.id))} />
              <EuiButtonIcon iconType="trash" color="danger" aria-label="Delete" onClick={() => props.onChange!(ops.remove(props.steps, step.id))} />
            </EuiFlexGroup>
          </EuiFlexItem>
        )}
      </EuiFlexGroup>
    </EuiPanel>
  );
};

const FlowList = ({ list, owner, branch, props }: { list: Step[]; owner?: string; branch?: Branch; props: FlowProps }) => {
  const edit = props.mode === 'edit';
  const insert = (at: InsertAt, t: StepType) => {
    const s = newStep(props.steps, t);
    props.onChange!(ops.insert(props.steps, at, s));
    props.onSelect?.(s);
  };
  return (
    <div>
      {edit && <><AddButton at={{ owner, branch, index: 0 }} onInsert={insert} /><Connector h={8} /></>}
      {!list.length && !edit && <EuiText size="xs" color="subdued" textAlign="center"><em>nothing</em></EuiText>}
      {list.map((s, i) => {
        const spec = STEP_SPEC[s.type];
        const res = props.results?.find((r) => r.step_id === s.id);
        return (
          <div key={s.id}>
            <StepCard step={s} props={props} index={i} count={list.length} />
            {spec?.branches && (
              <>
                <Connector />
                <EuiFlexGroup gutterSize="m" responsive={false} alignItems="flexStart">
                  {(['then', 'else'] as const).map((b, bi) => {
                    const taken = res?.branch === b;
                    const dim = props.mode === 'run' && res?.branch && !taken;
                    return (
                      <EuiFlexItem key={b} style={{ minWidth: 0, opacity: dim ? 0.4 : 1 }}>
                        <div style={{ borderTop: `2px solid ${bi === 0 ? '#54B399' : '#E7664C'}`, paddingTop: 6 }}>
                          <EuiText size="xs" textAlign="center">
                            <EuiBadge color={bi === 0 ? 'success' : 'danger'}>{spec.branches![bi]}{taken ? ' ✓' : ''}</EuiBadge>
                          </EuiText>
                          <Connector h={10} />
                          <FlowList list={s[b] ?? []} owner={s.id} branch={b} props={props} />
                        </div>
                      </EuiFlexItem>
                    );
                  })}
                </EuiFlexGroup>
              </>
            )}
            {(i < list.length - 1 || edit) && <Connector />}
            {edit && <><AddButton at={{ owner, branch, index: i + 1 }} onInsert={insert} />{i < list.length - 1 && <Connector h={8} />}</>}
          </div>
        );
      })}
    </div>
  );
};

export const TriggerCard = ({ trigger, onClick, selected }: { trigger: AlertTrigger; onClick?: () => void; selected?: boolean }) => (
  <EuiPanel paddingSize="s" hasBorder onClick={onClick} style={{ borderLeft: '4px solid #9170B8', maxWidth: 520, margin: '0 auto', cursor: onClick ? 'pointer' : undefined, outline: selected ? '2px solid #9170B8' : undefined }}>
    <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
      <EuiFlexItem grow={false}><EuiIcon type="bell" color="#9170B8" size="m" /></EuiFlexItem>
      <EuiFlexItem style={{ minWidth: 0 }}>
        <EuiText size="s"><strong>When an alert matches</strong></EuiText>
        <EuiText size="xs" color="subdued" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
          {triggerSummary(trigger)}{trigger.throttle_key && trigger.throttle_min ? ` · once per ${short(trigger.throttle_key, 30)} / ${trigger.throttle_min} min` : ''}
        </EuiText>
      </EuiFlexItem>
    </EuiFlexGroup>
  </EuiPanel>
);

export const Flow = (props: FlowProps & { trigger?: AlertTrigger; onTriggerClick?: () => void; triggerSelected?: boolean }) => (
  <div style={{ padding: '8px 4px', overflowX: 'auto' }}>
    <div style={{ minWidth: 360 }}>
      {props.trigger && <><TriggerCard trigger={props.trigger} onClick={props.onTriggerClick} selected={props.triggerSelected} /><Connector /></>}
      <FlowList list={props.steps} props={props} />
      {props.mode !== 'edit' && props.steps.length > 0 && (
        <>
          <Connector />
          <div style={{ display: 'flex', justifyContent: 'center' }}><EuiBadge color="hollow" iconType="checkInCircleFilled">end</EuiBadge></div>
        </>
      )}
    </div>
  </div>
);
