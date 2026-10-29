import React, { useState } from 'react';
import {
  EuiBasicTable, EuiButton, EuiButtonEmpty, EuiFieldText, EuiFlexGroup, EuiFlexItem, EuiFlyout, EuiFlyoutBody, EuiFlyoutFooter, EuiFlyoutHeader, EuiForm,
  EuiFormRow, EuiPanel, EuiSelect, EuiSpacer, EuiSwitch, EuiText, EuiTextArea, EuiTitle, EuiBadge, EuiConfirmModal, EuiComboBox,
} from '@elastic/eui';
import { Client, SEVERITIES } from '../../common';
import type { AgentRow, ClientInput } from '../services/api';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, useAsync } from './common';

const EMPTY: ClientInput = { name: '', emails: [], agents: [], groups: [], min_email_severity: 'medium', notes: '', enabled: true };
const split = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const toOptions = (xs: string[]) => xs.map((label) => ({ label }));

/** Multi-select over known values that also accepts typed ones (patterns like web-*, groups not created yet). */
const Picker = ({ value, onChange, options, placeholder, hint }: {
  value: string[]; onChange: (v: string[]) => void; options: Array<{ label: string; key?: string }>; placeholder: string; hint?: (label: string) => string | undefined;
}) => (
  <EuiComboBox
    renderOption={(o: any) => {
      const h = hint?.(o.label);
      return <span>{o.label}{h && <span style={{ opacity: 0.6 }}> — {h}</span>}</span>;
    }}
    fullWidth
    placeholder={placeholder}
    options={options}
    selectedOptions={toOptions(value)}
    onChange={(sel) => onChange([...new Set(sel.map((o) => o.label))])}
    onCreateOption={(v) => { const t = v.trim(); if (t && !value.includes(t)) onChange([...value, t]); }}
    customOptionText="Add {searchValue} (name, id or pattern like web-*)"
    isClearable
  />
);

const Editor = ({ initial, api, core, onClose, agents }: AppDeps & { initial: Client | ClientInput; onClose: (saved: boolean) => void; agents: AgentRow[] }) => {
  const [f, setF] = useState({ ...initial, emails: initial.emails.join('\n') });
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const id = (initial as Client).id;
  const save = async () => {
    setBusy(true);
    setErr(undefined);
    const body: ClientInput = { name: f.name, emails: split(f.emails), agents: f.agents, groups: f.groups, min_email_severity: f.min_email_severity, notes: f.notes, enabled: f.enabled };
    try {
      if (id) await api.updateClient(id, body); else await api.createClient(body);
      core.notifications.toasts.addSuccess(`Client ${body.name} saved`);
      onClose(true);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <EuiFlyout onClose={() => onClose(false)} size="m" ownFocus>
      <EuiFlyoutHeader hasBorder><EuiTitle size="s"><h2>{id ? `Edit ${initial.name}` : 'New client'}</h2></EuiTitle></EuiFlyoutHeader>
      <EuiFlyoutBody>
        <ErrorCallout error={err} />
        <EuiForm>
          <EuiFormRow label="Name" fullWidth><EuiFieldText fullWidth value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></EuiFormRow>
          <EuiFormRow label="Incident email recipients" helpText="One per line. These people receive escalated incidents for this client's endpoints." fullWidth>
            <EuiTextArea fullWidth rows={3} value={f.emails} onChange={(e) => setF({ ...f, emails: e.target.value })} placeholder="security@client.com" />
          </EuiFormRow>
          <EuiFormRow label="Agents" helpText="Pick enrolled agents, or type a name / id / pattern (web-*) and press Enter." fullWidth>
            <Picker value={f.agents} onChange={(v) => setF({ ...f, agents: v })} placeholder="Select agents"
              options={agents.map((a) => ({ key: a.id, label: a.name }))}
              hint={(name) => {
                const a = agents.find((x) => x.name === name);
                if (!a) return undefined;
                return [`id ${a.id}`, a.ip, a.client && a.client !== initial.name ? `now ${a.client}` : undefined].filter(Boolean).join(' · ');
              }} />
          </EuiFormRow>
          <EuiFormRow label="Wazuh agent groups" helpText="Every agent in these groups belongs to this client — new agents enrolled into the group are picked up automatically." fullWidth>
            <Picker value={f.groups} onChange={(v) => setF({ ...f, groups: v })} placeholder="Select groups" options={toOptions([...new Set(agents.flatMap((a) => a.groups))].sort())} />
          </EuiFormRow>
          <EuiFormRow label="Email when severity is at least" fullWidth>
            <EuiSelect fullWidth value={f.min_email_severity} onChange={(e) => setF({ ...f, min_email_severity: e.target.value as any })} options={SEVERITIES.map((s) => ({ value: s, text: s }))} />
          </EuiFormRow>
          <EuiFormRow label="Notes for the analyst" helpText="Context the AI uses when investigating this client's incidents: business hours, admin accounts, VPN / office IPs, authorised scanners, critical servers." fullWidth>
            <EuiTextArea fullWidth rows={5} value={f.notes} onChange={(e) => setF({ ...f, notes: e.target.value })} placeholder={'Office IP 203.0.113.10. IT admin: jsmith (works 08:00-18:00 AEST).\nQualys scans from 64.39.96.0/20 every Sunday.'} />
          </EuiFormRow>
          <EuiFormRow fullWidth><EuiSwitch label="Enabled" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /></EuiFormRow>
        </EuiForm>
      </EuiFlyoutBody>
      <EuiFlyoutFooter>
        <EuiFlexGroup justifyContent="spaceBetween">
          <EuiFlexItem grow={false}><EuiButtonEmpty onClick={() => onClose(false)}>Cancel</EuiButtonEmpty></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton fill isLoading={busy} onClick={save}>Save</EuiButton></EuiFlexItem>
        </EuiFlexGroup>
      </EuiFlyoutFooter>
    </EuiFlyout>
  );
};

export const ClientsPage = (deps: AppDeps) => {
  const { api, canWrite, core } = deps;
  const clients = useAsync(() => api.clients(), []);
  const agents = useAsync(() => api.agents(), []);
  const [edit, setEdit] = useState<Client | ClientInput>();
  const [del, setDel] = useState<Client>();
  if (!clients.data) return clients.error ? <ErrorCallout error={clients.error} /> : <Loading />;
  /** Move one agent to a client (by name), removing it from the client that listed it before. */
  const assign = async (a: AgentRow, clientId: string) => {
    const strip = (c: Client) => ({ ...c, agents: c.agents.filter((p) => p !== a.name && p !== a.id) });
    try {
      for (const c of clients.data ?? []) {
        const listed = c.agents.includes(a.name) || c.agents.includes(a.id);
        if (c.id === clientId && !listed) await api.updateClient(c.id, { ...c, agents: [...c.agents, a.name] });
        else if (c.id !== clientId && listed) await api.updateClient(c.id, strip(c));
      }
      core.notifications.toasts.addSuccess(clientId ? `${a.name} added to ${(clients.data ?? []).find((c) => c.id === clientId)?.name}` : `${a.name} unmapped`);
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
    clients.reload();
    agents.reload();
  };
  const close = (saved: boolean) => { setEdit(undefined); if (saved) { clients.reload(); agents.reload(); } };
  return (
    <>
      <EuiFlexGroup alignItems="center">
        <EuiFlexItem><EuiText size="s" color="subdued"><p>Which endpoints belong to which client, and who at the client is told about escalated incidents.</p></EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton fill iconType="plusInCircle" isDisabled={!canWrite} onClick={() => setEdit({ ...EMPTY })}>Add client</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiPanel hasBorder paddingSize="m">
        <EuiBasicTable items={clients.data} noItemsMessage="No clients yet — escalations go to the fallback addresses in Settings." columns={[
          { name: 'Client', render: (c: Client) => <b>{c.name}</b> },
          { name: 'Recipients', render: (c: Client) => c.emails.join(', ') || <EuiText size="xs" color="danger">none</EuiText> },
          { name: 'Agents / groups', truncateText: true, render: (c: Client) => [...c.agents, ...c.groups.map((g) => `group:${g}`)].join(', ') || '—' },
          { name: 'Emails from', width: '100px', render: (c: Client) => c.min_email_severity },
          { name: 'State', width: '90px', render: (c: Client) => (c.enabled ? <EuiBadge color="success">enabled</EuiBadge> : <EuiBadge>disabled</EuiBadge>) },
          { name: '', width: '120px', actions: [
            { name: 'Edit', description: 'Edit', icon: 'pencil', type: 'icon', enabled: () => canWrite, onClick: (c: Client) => setEdit(c) },
            { name: 'Delete', description: 'Delete', icon: 'trash', type: 'icon', color: 'danger', enabled: () => canWrite, onClick: (c: Client) => setDel(c) },
          ] as any },
        ]} />
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiPanel hasBorder paddingSize="m">
        <EuiTitle size="xxs"><h3>Agents</h3></EuiTitle>
        <ErrorCallout error={agents.error} />
        <EuiBasicTable items={agents.data ?? []} loading={agents.loading && !agents.data} columns={[
          { field: 'id', name: 'Id', width: '70px' },
          { field: 'name', name: 'Name' },
          { field: 'ip', name: 'IP' },
          { field: 'status', name: 'Status', width: '110px' },
          { name: 'Groups', render: (a: any) => a.groups.join(', ') },
          { name: 'Client', width: '220px', render: (a: AgentRow) => {
            const owner = (clients.data ?? []).find((c) => c.name === a.client);
            const viaGroup = owner && !owner.agents.some((p) => p === a.name || p === a.id);
            if (viaGroup || !canWrite) return a.client ?? <EuiText size="xs" color="warning">unmapped</EuiText>;
            return (
              <EuiSelect compressed value={owner?.id ?? ''} aria-label={`Client for ${a.name}`} onChange={(e) => assign(a, e.target.value)}
                options={[{ value: '', text: '— unmapped —' }, ...(clients.data ?? []).map((c) => ({ value: c.id, text: c.name }))]} />
            );
          } },
        ]} />
        <EuiText size="xs" color="subdued"><p>Pick a client to add the agent to it. Agents mapped through a Wazuh group are changed in the client's groups.</p></EuiText>
      </EuiPanel>
      {edit && <Editor {...deps} initial={edit} onClose={close} agents={agents.data ?? []} />}
      {del && (
        <EuiConfirmModal title={`Delete ${del.name}?`} onCancel={() => setDel(undefined)} confirmButtonText="Delete" buttonColor="danger"
          onConfirm={async () => { try { await api.deleteClient(del.id); clients.reload(); agents.reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } setDel(undefined); }}>
          <p>Its agents become unmapped: escalations for them go to the fallback addresses only.</p>
        </EuiConfirmModal>
      )}
    </>
  );
};
