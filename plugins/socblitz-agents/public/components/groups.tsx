import React, { useState } from 'react';
import {
  EuiFlexGroup, EuiFlexItem, EuiPanel, EuiTitle, EuiSpacer, EuiText, EuiButton, EuiButtonEmpty,
  EuiInMemoryTable, EuiBadge, EuiListGroup, EuiListGroupItem, EuiFieldText, EuiFormRow,
  EuiCodeBlock, EuiTextArea, EuiConfirmModal, EuiModal, EuiModalHeader, EuiModalHeaderTitle,
  EuiModalBody, EuiModalFooter, EuiComboBox, EuiCallOut, EuiTabbedContent, EuiToolTip,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, AgentStatus, OsBadge } from './common';
import type { Agent, Group } from '../../common';

const TEMPLATE = `<agent_config>

  <!-- Applies to every agent in this group. The manager merges it into the
       agent's own ossec.conf on enrolment and whenever this file changes. -->

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth.log</location>
  </localfile>

  <syscheck>
    <directories check_all="yes" realtime="yes">/etc,/usr/bin,/usr/sbin</directories>
  </syscheck>

</agent_config>
`;

export const Groups = ({ wazuh, core }: AppDeps) => {
  const groups = useAsync(() => wazuh.groups(), []);
  const [current, setCurrent] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [deleting, setDeleting] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const selected = current ?? groups.data?.[0]?.name ?? null;

  const create = async () => {
    const n = newName.trim();
    if (!n) return;
    setBusy(true);
    try {
      await wazuh.createGroup(n);
      core.notifications.toasts.addSuccess(`Group "${n}" created`);
      setNewName('');
      setCreating(false);
      await groups.reload();
      setCurrent(n);
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally { setBusy(false); }
  };

  const remove = async (name: string) => {
    setBusy(true);
    try {
      await wazuh.deleteGroup(name);
      core.notifications.toasts.addSuccess(`Group "${name}" deleted`);
      setCurrent(null);
      groups.reload();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally { setBusy(false); setDeleting(null); }
  };

  if (groups.loading && !groups.data) return <Loading text="Loading groups…" />;

  return (
    <>
      <ErrorCallout error={groups.error} title="Could not read groups from the manager" />
      <EuiText size="s" color="subdued">
        A group is a named configuration the manager pushes to every agent in it. Put an endpoint in a group and it
        picks the configuration up on its next check-in — nothing has to be edited on the endpoint itself.
      </EuiText>
      <EuiSpacer size="m" />
      <EuiFlexGroup>
        <EuiFlexItem grow={2}>
          <EuiPanel hasBorder hasShadow={false} paddingSize="s">
            <EuiFlexGroup alignItems="center" gutterSize="s">
              <EuiFlexItem><EuiTitle size="xxs"><h3>Groups</h3></EuiTitle></EuiFlexItem>
              <EuiFlexItem grow={false}>
                <EuiButtonEmpty size="xs" iconType="plusInCircle" onClick={() => setCreating(true)}>New</EuiButtonEmpty>
              </EuiFlexItem>
            </EuiFlexGroup>
            <EuiSpacer size="xs" />
            <EuiListGroup flush maxWidth={false}>
              {(groups.data ?? []).map((g: Group) => (
                <EuiListGroupItem
                  key={g.name}
                  label={`${g.name} (${g.count})`}
                  isActive={g.name === selected}
                  onClick={() => setCurrent(g.name)}
                  extraAction={g.name === 'default' ? undefined : {
                    iconType: 'trash', 'aria-label': `Delete ${g.name}`, onClick: () => setDeleting(g.name),
                  }}
                />
              ))}
            </EuiListGroup>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={7}>
          {selected ? <GroupDetail key={selected} name={selected} wazuh={wazuh} core={core} onChanged={groups.reload} />
            : <EuiText size="s" color="subdued">No groups yet.</EuiText>}
        </EuiFlexItem>
      </EuiFlexGroup>

      {creating ? (
        <EuiModal onClose={() => setCreating(false)}>
          <EuiModalHeader><EuiModalHeaderTitle><h2>New agent group</h2></EuiModalHeaderTitle></EuiModalHeader>
          <EuiModalBody>
            <EuiFormRow label="Group name" helpText="Letters, digits, dash and underscore.">
              <EuiFieldText value={newName} onChange={(e) => setNewName(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && create()} autoFocus />
            </EuiFormRow>
          </EuiModalBody>
          <EuiModalFooter>
            <EuiButtonEmpty onClick={() => setCreating(false)}>Cancel</EuiButtonEmpty>
            <EuiButton fill onClick={create} isLoading={busy} isDisabled={!newName.trim()}>Create</EuiButton>
          </EuiModalFooter>
        </EuiModal>
      ) : null}

      {deleting ? (
        <EuiConfirmModal
          title={`Delete group "${deleting}"?`}
          onCancel={() => setDeleting(null)}
          onConfirm={() => remove(deleting)}
          cancelButtonText="Cancel" confirmButtonText="Delete group" buttonColor="danger" isLoading={busy}
        >
          <p>Its agents move back to the <strong>default</strong> group and pick that configuration up on their next check-in.</p>
        </EuiConfirmModal>
      ) : null}
    </>
  );
};

const GroupDetail = ({ name, wazuh, core, onChanged }: {
  name: string; wazuh: AppDeps['wazuh']; core: AppDeps['core']; onChanged: () => void;
}) => {
  const conf = useAsync(() => wazuh.groupConfiguration(name), [name]);
  const members = useAsync(() => wazuh.groupAgents(name), [name]);
  const all = useAsync(() => wazuh.agents({ limit: 1000 }), []);
  const [draft, setDraft] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [adding, setAdding] = useState<Array<{ label: string; value: string }>>([]);

  const text = draft ?? conf.data ?? '';
  const dirty = draft !== null && draft !== (conf.data ?? '');

  const save = async () => {
    setSaving(true); setError(null);
    try {
      await wazuh.setGroupConfiguration(name, text);
      core.notifications.toasts.addSuccess(`Configuration saved for "${name}" — agents pick it up on their next check-in.`);
      setDraft(null);
      await conf.reload();
      onChanged();
    } catch (e: any) {
      setError(e.message);
    } finally { setSaving(false); }
  };

  const assign = async () => {
    if (!adding.length) return;
    setSaving(true);
    try {
      await wazuh.assignAgents(name, adding.map((a) => a.value));
      core.notifications.toasts.addSuccess(`${adding.length} agent(s) added to "${name}"`);
      setAdding([]);
      members.reload(); all.reload(); onChanged();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally { setSaving(false); }
  };

  const unassign = async (id: string) => {
    setSaving(true);
    try {
      await wazuh.unassignAgent(name, id);
      members.reload(); all.reload(); onChanged();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally { setSaving(false); }
  };

  const candidates = (all.data?.items ?? [])
    .filter((a) => !(a.group ?? []).includes(name))
    .map((a) => ({ label: `${a.name} (${a.id})`, value: a.id }));

  return (
    <EuiPanel hasBorder hasShadow={false}>
      <EuiFlexGroup alignItems="center">
        <EuiFlexItem><EuiTitle size="xs"><h3>{name}</h3></EuiTitle></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiBadge color="hollow">{members.data?.length ?? 0} agents</EuiBadge></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiTabbedContent
        tabs={[
          {
            id: 'config',
            name: 'Configuration (agent.conf)',
            content: (
              <>
                <EuiSpacer size="s" />
                <ErrorCallout error={conf.error ?? error} title="The manager rejected this configuration" />
                <EuiText size="xs" color="subdued">
                  This is the group's <code>agent.conf</code>. The manager validates it and rejects the whole file if the
                  XML is wrong, so a bad edit never reaches your endpoints.
                </EuiText>
                <EuiSpacer size="s" />
                {conf.loading && conf.data === undefined ? <Loading /> : (
                  <EuiTextArea
                    fullWidth rows={20}
                    value={text}
                    onChange={(e) => setDraft(e.target.value)}
                    style={{ fontFamily: 'monospace', fontSize: 13 }}
                  />
                )}
                <EuiSpacer size="s" />
                <EuiFlexGroup gutterSize="s" alignItems="center">
                  <EuiFlexItem grow={false}>
                    <EuiButton fill size="s" iconType="save" onClick={save} isLoading={saving} isDisabled={!dirty}>
                      Save and push
                    </EuiButton>
                  </EuiFlexItem>
                  <EuiFlexItem grow={false}>
                    <EuiButtonEmpty size="s" onClick={() => setDraft(null)} isDisabled={!dirty}>Discard changes</EuiButtonEmpty>
                  </EuiFlexItem>
                  <EuiFlexItem grow={false}>
                    <EuiToolTip content="Replace the editor with a starting example">
                      <EuiButtonEmpty size="s" iconType="documentEdit" onClick={() => setDraft(TEMPLATE)}>Insert example</EuiButtonEmpty>
                    </EuiToolTip>
                  </EuiFlexItem>
                  {dirty ? <EuiFlexItem grow={false}><EuiBadge color="warning">unsaved</EuiBadge></EuiFlexItem> : null}
                </EuiFlexGroup>
              </>
            ),
          },
          {
            id: 'members',
            name: `Agents (${members.data?.length ?? 0})`,
            content: (
              <>
                <EuiSpacer size="s" />
                <EuiFlexGroup gutterSize="s" alignItems="flexEnd">
                  <EuiFlexItem>
                    <EuiFormRow label="Add agents to this group" fullWidth>
                      <EuiComboBox fullWidth options={candidates} selectedOptions={adding}
                        onChange={(s) => setAdding(s as any)} isLoading={all.loading} placeholder="Search agents…" />
                    </EuiFormRow>
                  </EuiFlexItem>
                  <EuiFlexItem grow={false}>
                    <EuiButton size="s" onClick={assign} isLoading={saving} isDisabled={!adding.length}>Add</EuiButton>
                  </EuiFlexItem>
                </EuiFlexGroup>
                <EuiSpacer size="s" />
                <ErrorCallout error={members.error} />
                <EuiInMemoryTable<Agent>
                  items={members.data ?? []}
                  itemId="id"
                  loading={members.loading}
                  pagination={{ initialPageSize: 10 }}
                  search={{ box: { incremental: true } }}
                  columns={[
                    { field: 'id', name: 'ID', width: '70px' },
                    { field: 'name', name: 'Name', sortable: true },
                    { field: 'ip', name: 'IP' },
                    { field: 'status', name: 'Status', render: (s: string) => <AgentStatus status={s} /> },
                    { name: 'OS', render: (a: Agent) => <OsBadge agent={a} /> },
                    { name: '', width: '110px', render: (a: Agent) => (
                        <EuiButtonEmpty size="xs" color="danger" iconType="cross"
                          isDisabled={name === 'default'} onClick={() => unassign(a.id)}>Remove</EuiButtonEmpty>
                      ) },
                  ]}
                  noItemsMessage="No agents in this group yet."
                />
              </>
            ),
          },
        ]}
      />
    </EuiPanel>
  );
};
