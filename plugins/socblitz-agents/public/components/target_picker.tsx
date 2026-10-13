import React from 'react';
import { EuiFormRow, EuiRadioGroup, EuiComboBox, EuiSpacer, EuiText } from '@elastic/eui';
import type { JobTargets } from '../../common';
import type { Agent, Group } from '../../common';

/** Pick a run's targets: specific agents, whole groups, or the entire fleet. */
export const TargetPicker = ({ value, onChange, agents, groups }: { value: JobTargets; onChange: (t: JobTargets) => void; agents: Agent[]; groups: Group[] }) => {
  const agentOpts = agents.map((a) => ({ label: `${a.name} (${a.id})`, value: a.id }));
  const groupOpts = groups.map((g) => ({ label: `${g.name} (${g.count})`, value: g.name }));
  return (
    <>
      <EuiRadioGroup
        idSelected={value.mode}
        onChange={(id) => onChange({ ...value, mode: id as JobTargets['mode'] })}
        options={[
          { id: 'agents', label: 'Specific agents' },
          { id: 'groups', label: 'Agent groups' },
          { id: 'all', label: 'All enrolled agents' },
        ]}
      />
      <EuiSpacer size="s" />
      {value.mode === 'agents' ? (
        <EuiFormRow label="Agents" fullWidth>
          <EuiComboBox
            fullWidth
            options={agentOpts}
            selectedOptions={agentOpts.filter((o) => value.agents.includes(o.value!))}
            onChange={(sel) => onChange({ ...value, agents: sel.map((s) => s.value as string) })}
            placeholder="Choose endpoints"
          />
        </EuiFormRow>
      ) : value.mode === 'groups' ? (
        <EuiFormRow label="Groups" fullWidth>
          <EuiComboBox
            fullWidth
            options={groupOpts}
            selectedOptions={groupOpts.filter((o) => value.groups.includes(o.value!))}
            onChange={(sel) => onChange({ ...value, groups: sel.map((s) => s.value as string) })}
            placeholder="Choose groups"
          />
        </EuiFormRow>
      ) : (
        <EuiText size="s" color="subdued">The script runs on every enrolled agent whose OS matches (and that has a forensics client online).</EuiText>
      )}
    </>
  );
};

export const describeTargets = (t: JobTargets): string =>
  t.mode === 'all' ? 'All agents' : t.mode === 'groups' ? `Groups: ${t.groups.join(', ') || '—'}` : `${t.agents.length} agent(s)`;
