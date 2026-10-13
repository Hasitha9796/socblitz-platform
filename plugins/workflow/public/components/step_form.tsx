import React, { useMemo, useState } from 'react';
import {
  EuiFlyout, EuiFlyoutHeader, EuiFlyoutBody, EuiFlyoutFooter, EuiTitle, EuiText, EuiForm, EuiFormRow, EuiFieldText, EuiTextArea, EuiFieldNumber, EuiSelect,
  EuiSwitch, EuiButton, EuiButtonEmpty, EuiButtonIcon, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiAccordion, EuiBadge, EuiCallOut, EuiComboBox, EuiToolTip, EuiCode, EuiTextColor,
} from '@elastic/eui';
import { AlertTrigger, ConditionRule, CONDITION_OPS, FieldSpec, Step, STEP_SPEC, walkSteps } from '../../common';
import { allIds } from './flow';

// ------------------------------------------------------------ variable picker

/** Flatten an alert into leaf paths (for the variable picker). */
export function alertPaths(obj: any, prefix = 'alert', out: Array<{ path: string; value: string }> = [], depth = 0): Array<{ path: string; value: string }> {
  if (!obj || typeof obj !== 'object' || depth > 6) return out;
  for (const [k, v] of Object.entries(obj)) {
    const p = `${prefix}.${k}`;
    if (v && typeof v === 'object' && !Array.isArray(v)) alertPaths(v, p, out, depth + 1);
    else out.push({ path: p, value: Array.isArray(v) ? v.join(', ') : String(v) });
  }
  return out;
}

const COMMON_ALERT_PATHS = ['alert.rule.id', 'alert.rule.level', 'alert.rule.description', 'alert.rule.groups', 'alert.agent.id', 'alert.agent.name', 'alert.agent.ip', 'alert.data.srcip', 'alert.data.dstuser', 'alert.data.srcuser', 'alert.full_log', 'alert.timestamp'];

/** Outputs of steps that run before `stepId` (ancestors' earlier siblings included). */
function priorOutputs(steps: Step[], stepId: string): Array<{ path: string; from: string }> {
  const out: Array<{ path: string; from: string }> = [];
  let done = false;
  const scan = (list: Step[]) => {
    for (const s of list) {
      if (done) return;
      if (s.id === stepId) { done = true; return; }
      const spec = STEP_SPEC[s.type];
      for (const o of spec?.outputs ?? []) out.push({ path: `steps.${s.id}.${o}`, from: s.name || spec.label });
      out.push({ path: `steps.${s.id}.status`, from: s.name || spec?.label || s.type });
      if (s.then) scan(s.then);
      if (s.else) scan(s.else);
    }
  };
  scan(steps);
  out.push({ path: 'case.id', from: 'case opened earlier in the run' }, { path: 'case.case_number', from: 'case opened earlier in the run' });
  out.push({ path: 'workflow.name', from: 'this workflow' }, { path: 'run.id', from: 'this run' }, { path: 'run.mode', from: 'simulate | live' });
  return out;
}

export const VariablePicker = ({ steps, stepId, sample }: { steps: Step[]; stepId?: string; sample?: Record<string, any> }) => {
  const [copied, setCopied] = useState<string>();
  const alertVars = useMemo(() => (sample ? alertPaths(sample).filter((x) => x.value.length < 300).slice(0, 150) : COMMON_ALERT_PATHS.map((p) => ({ path: p, value: '' }))), [sample]);
  const prior = useMemo(() => (stepId ? priorOutputs(steps, stepId) : []), [steps, stepId]);
  const copy = (p: string) => {
    const txt = `{{${p}}}`;
    try { navigator.clipboard?.writeText(txt); } catch { /* insecure context */ }
    setCopied(p);
    setTimeout(() => setCopied(undefined), 1500);
  };
  const Item = ({ path, hint }: { path: string; hint?: string }) => (
    <div style={{ cursor: 'pointer', padding: '2px 0' }} onClick={() => copy(path)} title="Click to copy">
      <EuiCode transparentBackground>{`{{${path}}}`}</EuiCode>{' '}
      {copied === path ? <EuiBadge color="success">copied</EuiBadge> : hint ? <EuiTextColor color="subdued"><small>{hint.length > 50 ? `${hint.slice(0, 50)}…` : hint}</small></EuiTextColor> : null}
    </div>
  );
  return (
    <>
      <EuiText size="xs" color="subdued">Click to copy. Fallbacks: <EuiCode>{'{{a || b || "default"}}'}</EuiCode> · filters: <EuiCode>{'| json | lower | upper | join | first | count'}</EuiCode></EuiText>
      <EuiSpacer size="s" />
      {prior.length > 0 && (
        <EuiAccordion id="vars-steps" buttonContent={<EuiText size="s"><strong>Earlier steps</strong> ({prior.length})</EuiText>} initialIsOpen paddingSize="s">
          {prior.map((p) => <Item key={p.path} path={p.path} hint={p.from} />)}
        </EuiAccordion>
      )}
      <EuiAccordion id="vars-alert" buttonContent={<EuiText size="s"><strong>Alert fields</strong> {sample ? '(from the sample alert)' : ''}</EuiText>} initialIsOpen={!prior.length} paddingSize="s">
        <div style={{ maxHeight: 280, overflowY: 'auto' }}>{alertVars.map((v) => <Item key={v.path} path={v.path} hint={v.value} />)}</div>
      </EuiAccordion>
    </>
  );
};

// ------------------------------------------------------------ fields

const ConditionsField = ({ value, onChange }: { value: ConditionRule[]; onChange: (v: ConditionRule[]) => void }) => {
  const rules = Array.isArray(value) ? value : [];
  const set = (i: number, patch: Partial<ConditionRule>) => onChange(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const unary = (op: string) => ['exists', 'not_exists', 'public_ip', 'private_ip'].includes(op);
  return (
    <>
      {rules.map((r, i) => (
        <EuiFlexGroup key={i} gutterSize="xs" alignItems="center" responsive={false} style={{ marginBottom: 4 }}>
          <EuiFlexItem grow={3}><EuiFieldText compressed placeholder="{{alert.rule.level}}" value={r.left} onChange={(e) => set(i, { left: e.target.value })} /></EuiFlexItem>
          <EuiFlexItem grow={2}><EuiSelect compressed options={CONDITION_OPS.map((o) => ({ value: o.value, text: o.text }))} value={r.op} onChange={(e) => set(i, { op: e.target.value as any })} /></EuiFlexItem>
          <EuiFlexItem grow={2}>{!unary(r.op) && <EuiFieldText compressed placeholder="value" value={r.right ?? ''} onChange={(e) => set(i, { right: e.target.value })} />}</EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButtonIcon iconType="cross" aria-label="Remove condition" color="danger" onClick={() => onChange(rules.filter((_, j) => j !== i))} /></EuiFlexItem>
        </EuiFlexGroup>
      ))}
      <EuiButtonEmpty size="xs" iconType="plusInCircle" onClick={() => onChange([...rules, { left: '', op: 'equals', right: '' }])}>Add condition</EuiButtonEmpty>
    </>
  );
};

export const FieldInput = ({ f, value, onChange }: { f: FieldSpec; value: any; onChange: (v: any) => void }) => {
  switch (f.kind) {
    case 'textarea': case 'lines':
      return <EuiTextArea fullWidth rows={f.kind === 'lines' ? 5 : 4} value={value ?? ''} placeholder={f.placeholder} onChange={(e) => onChange(e.target.value)} style={{ fontFamily: f.kind === 'lines' ? 'monospace' : undefined }} />;
    case 'number':
      return <EuiFieldNumber fullWidth value={value ?? ''} onChange={(e) => onChange(e.target.value === '' ? '' : Number(e.target.value))} />;
    case 'select':
      return <EuiSelect fullWidth options={f.options ?? []} value={value ?? ''} onChange={(e) => onChange(e.target.value)} />;
    case 'switch':
      return <EuiSwitch label={value ? 'yes' : 'no'} checked={!!value} onChange={(e) => onChange(e.target.checked)} />;
    case 'conditions':
      return <ConditionsField value={value} onChange={onChange} />;
    default:
      return <EuiFieldText fullWidth value={value ?? ''} placeholder={f.placeholder} onChange={(e) => onChange(e.target.value)} />;
  }
};

// ------------------------------------------------------------ step flyout

export const StepFlyout = ({ step, steps, sample, onSave, onClose, readOnly }: {
  step: Step; steps: Step[]; sample?: Record<string, any>; onSave: (s: Step, oldId: string) => void; onClose: () => void; readOnly?: boolean;
}) => {
  const spec = STEP_SPEC[step.type];
  const [draft, setDraft] = useState<Step>(JSON.parse(JSON.stringify(step)));
  const ids = allIds(steps);
  ids.delete(step.id);
  const idError = !/^[a-z][a-z0-9_]{0,40}$/.test(draft.id) ? 'lowercase letters, digits and _, starting with a letter' : ids.has(draft.id) ? 'already used by another step' : undefined;
  let refs = 0;
  if (draft.id !== step.id) walkSteps(steps, (s) => { if (JSON.stringify(s.params).includes(`steps.${step.id}.`)) refs++; });
  const setParam = (k: string, v: any) => setDraft({ ...draft, params: { ...draft.params, [k]: v } });
  return (
    <EuiFlyout onClose={onClose} size="m" ownFocus aria-labelledby="stepFlyoutTitle">
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size="s"><h2 id="stepFlyoutTitle">{spec.label}</h2></EuiTitle>
        <EuiText size="s" color="subdued"><p>{spec.description}</p></EuiText>
        {spec.effect === 'contain' && <><EuiSpacer size="s" /><EuiCallOut size="s" color="warning" iconType="bolt" title="Containment step — runs for real only when the workflow is in LIVE mode. Protected IPs, accounts and agents (Settings) are always refused." /></>}
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <EuiFlexGroup gutterSize="l">
          <EuiFlexItem grow={3}>
            <EuiForm component="form" onSubmit={(e: React.FormEvent) => e.preventDefault()}>
              <EuiFlexGroup gutterSize="s">
                <EuiFlexItem><EuiFormRow label="Name" fullWidth><EuiFieldText fullWidth value={draft.name ?? ''} onChange={(e) => setDraft({ ...draft, name: e.target.value })} /></EuiFormRow></EuiFlexItem>
                <EuiFlexItem><EuiFormRow label="Step id" helpText={idError ? undefined : `Outputs: {{steps.${draft.id}.…}}`} isInvalid={!!idError} error={idError} fullWidth>
                  <EuiFieldText fullWidth value={draft.id} isInvalid={!!idError} onChange={(e) => setDraft({ ...draft, id: e.target.value.trim() })} />
                </EuiFormRow></EuiFlexItem>
              </EuiFlexGroup>
              {refs > 0 && <EuiCallOut size="s" color="warning" title={`${refs} other step(s) reference steps.${step.id} — update them after renaming.`} />}
              {spec.fields.map((f) => (
                <EuiFormRow key={f.key} label={<span>{f.label}{f.required && <span style={{ color: '#E7664C' }}> *</span>}</span>} helpText={f.help} fullWidth>
                  <FieldInput f={f} value={draft.params?.[f.key]} onChange={(v) => setParam(f.key, v)} />
                </EuiFormRow>
              ))}
              {spec.effect !== 'flow' && (
                <EuiFormRow label="On failure" fullWidth>
                  <EuiSwitch label="Continue the run if this step fails" checked={!!draft.continue_on_error} onChange={(e) => setDraft({ ...draft, continue_on_error: e.target.checked })} />
                </EuiFormRow>
              )}
              {spec.outputs && <EuiText size="xs" color="subdued"><p>Exposes {spec.outputs.map((o, i) => <React.Fragment key={o}>{i ? ', ' : ''}<EuiCode>{o}</EuiCode></React.Fragment>)}</p></EuiText>}
            </EuiForm>
          </EuiFlexItem>
          <EuiFlexItem grow={2} style={{ minWidth: 240 }}>
            <EuiTitle size="xxs"><h3>Variables</h3></EuiTitle>
            <EuiSpacer size="xs" />
            <VariablePicker steps={steps} stepId={step.id} sample={sample} />
          </EuiFlexItem>
        </EuiFlexGroup>
      </EuiFlyoutBody>
      <EuiFlyoutFooter>
        <EuiFlexGroup justifyContent="spaceBetween">
          <EuiFlexItem grow={false}><EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty></EuiFlexItem>
          {!readOnly && <EuiFlexItem grow={false}><EuiButton fill isDisabled={!!idError} onClick={() => onSave(draft, step.id)}>Apply</EuiButton></EuiFlexItem>}
        </EuiFlexGroup>
      </EuiFlyoutFooter>
    </EuiFlyout>
  );
};

// ------------------------------------------------------------ trigger flyout

const COMMON_GROUPS = ['phishing', 'authentication_failed', 'authentication_success', 'brute_force', 'virus', 'virustotal', 'web', 'attack', 'geoip', 'geoip_bruteforce', 'syscheck', 'windows_defender', 'socblitz_ueba', 'socblitz_patch', 'fortigate', 'ids'];

export const TriggerFlyout = ({ trigger, onSave, onClose, readOnly }: { trigger: AlertTrigger; onSave: (t: AlertTrigger) => void; onClose: () => void; readOnly?: boolean }) => {
  const [t, setT] = useState<AlertTrigger>({ ...trigger });
  const opt = (xs: string[]) => xs.map((x) => ({ label: x }));
  return (
    <EuiFlyout onClose={onClose} size="s" ownFocus aria-labelledby="trigFlyoutTitle">
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size="s"><h2 id="trigFlyoutTitle">Trigger</h2></EuiTitle>
        <EuiText size="s" color="subdued"><p>Which alerts start this workflow. All set conditions must match. The engine checks new alerts every few seconds.</p></EuiText>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <EuiFormRow label="Rule IDs" helpText="Any of these (type and press Enter). Empty = any rule." fullWidth>
          <EuiComboBox fullWidth noSuggestions selectedOptions={opt(t.rule_ids)} onCreateOption={(v) => setT({ ...t, rule_ids: [...new Set([...t.rule_ids, ...v.split(/[\s,]+/).filter(Boolean)])] })} onChange={(sel) => setT({ ...t, rule_ids: sel.map((s) => s.label) })} />
        </EuiFormRow>
        <EuiFormRow label="Rule groups" helpText="Any of these. Empty = any group." fullWidth>
          <EuiComboBox fullWidth options={opt(COMMON_GROUPS)} selectedOptions={opt(t.groups)} onCreateOption={(v) => setT({ ...t, groups: [...new Set([...t.groups, v.trim()])] })} onChange={(sel) => setT({ ...t, groups: sel.map((s) => s.label) })} />
        </EuiFormRow>
        <EuiFormRow label="Minimum level" fullWidth>
          <EuiFieldNumber fullWidth min={0} max={16} value={t.min_level} onChange={(e) => setT({ ...t, min_level: Number(e.target.value) || 0 })} />
        </EuiFormRow>
        <EuiFormRow label="Extra query (optional)" helpText={<>Lucene, e.g. <EuiCode>agent.name:AppServer2 AND NOT data.srcip:10.*</EuiCode></>} fullWidth>
          <EuiFieldText fullWidth value={t.query} onChange={(e) => setT({ ...t, query: e.target.value })} />
        </EuiFormRow>
        <EuiSpacer />
        <EuiTitle size="xxs"><h3>Throttle</h3></EuiTitle>
        <EuiText size="xs" color="subdued"><p>Run at most once per key per window — e.g. one run per attacker IP per hour, however many alerts it causes.</p></EuiText>
        <EuiFormRow label="Key" fullWidth><EuiFieldText fullWidth placeholder="{{alert.data.srcip}}" value={t.throttle_key} onChange={(e) => setT({ ...t, throttle_key: e.target.value })} /></EuiFormRow>
        <EuiFormRow label="Window (minutes, 0 = off)" fullWidth><EuiFieldNumber fullWidth min={0} value={t.throttle_min} onChange={(e) => setT({ ...t, throttle_min: Number(e.target.value) || 0 })} /></EuiFormRow>
        {!t.rule_ids.length && !t.groups.length && !t.query && <EuiCallOut size="s" color="warning" title={`No rule, group or query set — the workflow will start on every alert of level ${t.min_level || 12} and above.`} />}
      </EuiFlyoutBody>
      <EuiFlyoutFooter>
        <EuiFlexGroup justifyContent="spaceBetween">
          <EuiFlexItem grow={false}><EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty></EuiFlexItem>
          {!readOnly && <EuiFlexItem grow={false}><EuiToolTip content="Applies to the editor; Save the workflow to keep it"><EuiButton fill onClick={() => onSave(t)}>Apply</EuiButton></EuiToolTip></EuiFlexItem>}
        </EuiFlexGroup>
      </EuiFlyoutFooter>
    </EuiFlyout>
  );
};
