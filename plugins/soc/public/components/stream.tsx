import React, { useEffect, useRef, useState } from 'react';
import {
  EuiButton, EuiCodeBlock, EuiDescriptionList, EuiFlyout, EuiFlyoutBody, EuiFlyoutHeader, EuiLoadingSpinner, EuiSpacer, EuiTitle,
} from '@elastic/eui';
import type { StreamItem } from '../../common';
import type { SocApi } from '../services/api';
import { Panel, SevBadge } from './styles';

const POLL_MS = 5000;
const LEVELS = [0, 3, 5, 7, 10, 12];

const hms = (ts: string) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });

export const LiveStream = ({ api, onDiscover }: { api: SocApi; onDiscover: (kql: string, from?: string) => void }) => {
  const [items, setItems] = useState<StreamItem[]>([]);
  const [rate, setRate] = useState(0);
  const [paused, setPaused] = useState(false);
  const [minLevel, setMinLevel] = useState(3);
  const [error, setError] = useState<string | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<StreamItem | null>(null);
  const seen = useRef<Set<string> | null>(null);

  useEffect(() => {
    if (paused) return;
    let alive = true;
    seen.current = null; // a new filter is a new baseline: don't flash everything
    const load = async () => {
      try {
        const s = await api.stream(minLevel);
        if (!alive) return;
        const prev = seen.current;
        setFresh(new Set(prev ? s.items.filter((i) => !prev.has(i.id)).map((i) => i.id) : []));
        seen.current = new Set(s.items.map((i) => i.id));
        setItems(s.items);
        setRate(s.rate);
        setError(null);
      } catch (e: any) {
        if (alive) setError(e?.message ?? String(e));
      }
    };
    load();
    const t = setInterval(load, POLL_MS);
    return () => { alive = false; clearInterval(t); };
  }, [api, minLevel, paused]);

  return (
    <Panel
      area="stream"
      className="soc-stream"
      title="Live alert stream"
      sub={
        <span style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}>
          {rate}/min
          <select className="soc-select" value={minLevel} onChange={(e) => setMinLevel(Number(e.target.value))} aria-label="Minimum rule level">
            {LEVELS.map((l) => <option key={l} value={l}>level ≥ {l}</option>)}
          </select>
          <button className={`soc-btn ${paused ? '' : 'accent'}`} onClick={() => setPaused(!paused)}>{paused ? 'Resume' : 'Pause'}</button>
        </span>
      }
    >
      <div className="soc-stream-body">
        {error && <div className="soc-error" style={{ margin: 8 }}>{error}</div>}
        <table>
          <colgroup>
            <col style={{ width: 84 }} />
            <col style={{ width: 64 }} />
            <col />
            <col style={{ width: '38%' }} />
          </colgroup>
          <thead>
            <tr><th>TIME</th><th>SEV</th><th>RULE</th><th>SOURCE → TARGET</th></tr>
          </thead>
          <tbody>
            {items.length === 0 && !error && <tr><td colSpan={4} className="soc-empty">No alerts at level ≥ {minLevel} in the last 7 days</td></tr>}
            {items.map((i) => (
              <tr key={i.id} className={`soc-row ${fresh.has(i.id) ? 'fresh' : ''}`} onClick={() => setSelected(i)} title={`${i.rule_id} · ${i.description}`}>
                <td className="t">{hms(i.timestamp)}</td>
                <td><SevBadge level={i.level} /></td>
                <td>{i.description}</td>
                <td>
                  <span>{i.srcip ?? i.agent ?? '—'}</span>
                  <span className="arrow">→</span>
                  <span className="tgt">{i.target ?? (i.srcip ? i.agent : undefined) ?? '—'}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {selected && <AlertFlyout api={api} item={selected} onClose={() => setSelected(null)} onDiscover={onDiscover} />}
    </Panel>
  );
};

const AlertFlyout = ({ api, item, onClose, onDiscover }: {
  api: SocApi; item: StreamItem; onClose: () => void; onDiscover: (kql: string, from?: string) => void;
}) => {
  const [doc, setDoc] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.alert(item.index, item.id).then(setDoc, (e) => setError(e?.message ?? String(e)));
  }, [api, item]);
  const list = [
    { title: 'Time', description: new Date(item.timestamp).toLocaleString() },
    { title: 'Rule', description: `${item.rule_id} (level ${item.level}) — ${item.description}` },
    { title: 'Agent', description: item.agent ?? '—' },
    { title: 'Source IP', description: item.srcip ?? '—' },
    { title: 'Target', description: item.target ?? '—' },
    { title: 'Groups', description: item.groups.join(', ') || '—' },
    { title: 'MITRE', description: item.mitre.join(', ') || '—' },
  ];
  return (
    <EuiFlyout onClose={onClose} size="m" ownFocus>
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size="s"><h2>{item.description}</h2></EuiTitle>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <EuiDescriptionList type="column" compressed listItems={list} />
        <EuiSpacer />
        <EuiButton size="s" iconType="discoverApp" onClick={() => onDiscover(`_id:"${item.id}"`, 'now-7d')}>Open in Discover</EuiButton>
        {item.srcip && (
          <EuiButton size="s" style={{ marginLeft: 8 }} onClick={() => onDiscover(`data.srcip:"${item.srcip}"`)}>All alerts from {item.srcip}</EuiButton>
        )}
        <EuiSpacer />
        {error && <p>{error}</p>}
        {!doc && !error && <EuiLoadingSpinner />}
        {doc && <EuiCodeBlock language="json" fontSize="s" paddingSize="s" isCopyable>{JSON.stringify(doc, null, 2)}</EuiCodeBlock>}
      </EuiFlyoutBody>
    </EuiFlyout>
  );
};
