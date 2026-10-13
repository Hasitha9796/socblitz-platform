import React, { useEffect, useRef, useState } from 'react';
import {
  EuiButton, EuiButtonEmpty, EuiCallOut, EuiFieldText, EuiFlexGroup, EuiFlexItem, EuiPanel, EuiSelect, EuiSpacer, EuiText,
} from '@elastic/eui';
import type { AgentCtx } from '../agent_detail';
import type { RemoteClient, Shell as ShellKind } from '../../../common';
import { SHELLS } from '../../../common';

const POLL_MS = 1500;
const HISTORY_MAX = 200;

interface Entry {
  id: number;
  shell: ShellKind;
  cmd: string;
  state: 'running' | 'done' | 'error' | 'cancelled';
  stdout: string;
  stderr: string;
  code?: number;
  flowId?: string;
  error?: string;
}

/**
 * Remote console: each command is submitted through
 * /api/socblitz_agents/remote/clients/{id}/exec (SocBlitz.Remote.Exec) and polled until the
 * flow finishes. Commands are independent — the working directory and
 * environment do not carry over from one line to the next.
 */
export const Shell = ({ agent, client, remote, core }: AgentCtx & { client: RemoteClient }) => {
  const [shell, setShell] = useState<ShellKind>('auto');
  const [cmd, setCmd] = useState('');
  const [entries, setEntries] = useState<Entry[]>([]);
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);
  const running = entries.find((e) => e.state === 'running');
  const outRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const seq = useRef(0);

  useEffect(() => {
    if (outRef.current) outRef.current.scrollTop = outRef.current.scrollHeight;
  }, [entries]);

  const patch = (id: number, p: Partial<Entry>) => setEntries((es) => es.map((e) => (e.id === id ? { ...e, ...p } : e)));

  // Poll the running flow until it leaves RUNNING.
  useEffect(() => {
    if (!running?.flowId) return;
    const { id, flowId } = running;
    let stop = false;
    const tick = async () => {
      try {
        const r = await remote.execStatus(client.client_id, flowId);
        if (stop) return;
        if (r.state === 'RUNNING') { patch(id, { stdout: r.stdout, stderr: r.stderr }); return; }
        patch(id, {
          stdout: r.stdout, stderr: r.stderr, code: r.return_code,
          state: r.state === 'FINISHED' ? 'done' : 'error',
          error: r.state === 'FINISHED' ? undefined : r.log || `flow ${r.state}`,
        });
      } catch (e: any) {
        if (!stop) patch(id, { state: 'error', error: e?.message ?? String(e) });
      }
    };
    tick();
    const t = setInterval(tick, POLL_MS);
    return () => { stop = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running?.flowId]);

  const run = async () => {
    const script = cmd.trim();
    if (!script || running) return;
    const id = ++seq.current;
    setEntries((es) => [...es, { id, shell, cmd: script, state: 'running', stdout: '', stderr: '' }]);
    setHistory((h) => [script, ...h.filter((x) => x !== script)].slice(0, HISTORY_MAX));
    setHistIdx(-1);
    setCmd('');
    try {
      const { flow_id } = await remote.exec(client.client_id, { shell, script });
      patch(id, { flowId: flow_id });
    } catch (e: any) {
      patch(id, { state: 'error', error: e?.message ?? String(e) });
    }
  };

  const cancel = async () => {
    if (!running?.flowId) return;
    try {
      await remote.execCancel(client.client_id, running.flowId);
      patch(running.id, { state: 'cancelled' });
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    }
  };

  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') { e.preventDefault(); run(); return; }
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      const next = e.key === 'ArrowUp' ? Math.min(histIdx + 1, history.length - 1) : Math.max(histIdx - 1, -1);
      setHistIdx(next);
      setCmd(next === -1 ? '' : history[next]);
      return;
    }
    if (e.key === 'c' && e.ctrlKey && running) { e.preventDefault(); cancel(); }
  };

  const prompt = `${agent.name}${shell === 'auto' ? '' : ` (${shell})`} $`;

  return (
    <>
      {!client.online && (
        <>
          <EuiCallOut size="s" color="warning" iconType="alert" title="The forensics client is offline; commands will queue until the endpoint reconnects." />
          <EuiSpacer size="s" />
        </>
      )}
      <EuiPanel paddingSize="s" hasShadow={false} hasBorder style={{ background: '#1d1e24' }}>
        <div
          ref={outRef}
          style={{ height: 420, overflowY: 'auto', fontFamily: 'Roboto Mono, Menlo, monospace', fontSize: 12, color: '#dfe5ef', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}
        >
          {entries.length === 0 && (
            <span style={{ color: '#98a2b3' }}>
              Remote console for {agent.name} — type a command and press Enter. Each command runs in a fresh {shell === 'auto' ? 'shell' : shell} on the endpoint; cwd and variables are not kept between commands.
            </span>
          )}
          {entries.map((e) => (
            <div key={e.id} style={{ marginBottom: 8 }}>
              <span style={{ color: '#54b399' }}>{agent.name}{e.shell === 'auto' ? '' : ` (${e.shell})`} $ </span>
              <span style={{ color: '#fff' }}>{e.cmd}</span>
              {'\n'}
              {e.stdout}
              {e.stderr && <span style={{ color: '#ff7e62' }}>{e.stderr}</span>}
              {e.state === 'running' && <span style={{ color: '#98a2b3' }}>… running{e.flowId ? ` (flow ${e.flowId})` : ''}</span>}
              {e.state === 'cancelled' && <span style={{ color: '#f5a700' }}>^C cancelled</span>}
              {e.state === 'error' && <span style={{ color: '#ff7e62' }}>error: {e.error}</span>}
              {e.state === 'done' && e.code !== undefined && e.code !== 0 && <span style={{ color: '#f5a700' }}>[exit {e.code}]</span>}
            </div>
          ))}
        </div>
      </EuiPanel>
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiSelect
            compressed
            options={SHELLS.map((s) => ({ value: s, text: s }))}
            value={shell}
            onChange={(e) => setShell(e.target.value as ShellKind)}
            aria-label="Shell"
          />
        </EuiFlexItem>
        <EuiFlexItem>
          <EuiFieldText
            compressed
            fullWidth
            inputRef={inputRef as any}
            prepend={prompt}
            placeholder={running ? 'Waiting for the previous command…' : 'command'}
            value={cmd}
            onChange={(e) => { setCmd(e.target.value); setHistIdx(-1); }}
            onKeyDown={onKey}
            disabled={Boolean(running)}
            autoFocus
          />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          {running ? (
            <EuiButton size="s" color="danger" iconType="stop" onClick={cancel}>Cancel</EuiButton>
          ) : (
            <EuiButton size="s" fill iconType="play" onClick={run} isDisabled={!cmd.trim()}>Run</EuiButton>
          )}
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButtonEmpty size="s" iconType="eraser" onClick={() => setEntries([])} isDisabled={entries.length === 0}>Clear</EuiButtonEmpty>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="xs" />
      <EuiText size="xs" color="subdued">Enter runs · ↑/↓ history · Ctrl+C cancels · output is also kept in the flow log on the forensics server.</EuiText>
    </>
  );
};
