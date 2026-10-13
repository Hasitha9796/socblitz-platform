import React, { useState } from 'react';
import { MitreCell, Overview, severityOf } from '../../common';
import { fmt, Panel, SEV_COLOR } from './styles';

export const TopIps = ({ data, onSource }: { data: Overview; onSource: (ips: string[]) => void }) => {
  const rows = data.sources.filter((s) => !s.internal).slice(0, 8);
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <Panel area="ips" title="Top attacker IPs" sub="external · by alerts">
      <div className="soc-ips">
      {rows.length === 0 && <div className="soc-empty">No external source IPs in this range</div>}
      {rows.map((r) => {
        const c = SEV_COLOR[severityOf(r.max_level)];
        return (
          <div key={r.ip} className="soc-ip" onClick={() => onSource([r.ip])} title={`Max rule level ${r.max_level} — open in Discover`}>
            <div style={{ minWidth: 0 }}>
              <div className="soc-ip-addr">{r.ip}</div>
              <div className="soc-ip-geo">{[r.city, r.country].filter(Boolean).join(' · ') || 'no geo entry'}</div>
            </div>
            <div className="soc-bar"><div style={{ width: `${(r.count / max) * 100}%`, background: c }} /></div>
            <div className="soc-ip-n">{fmt(r.count)}</div>
          </div>
        );
      })}
      </div>
    </Panel>
  );
};

const PER_COLUMN = 6;

const TechCell = ({ t, onClick }: { t: MitreCell; onClick: () => void }) => {
  const c = SEV_COLOR[severityOf(t.max_level)];
  return (
    <div
      className="soc-tech"
      style={{ borderColor: `${c}aa`, background: `${c}26`, color: '#fff' }}
      title={`${t.id} ${t.name}\n${t.count.toLocaleString()} alerts · max level ${t.max_level}`}
      onClick={onClick}
    >
      <span>{t.id}</span>
      <span style={{ color: c }}>{fmt(t.count)}</span>
    </div>
  );
};

export const Mitre = ({ data, onTechnique }: { data: Overview; onTechnique: (id: string) => void }) => {
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const { tactics, techniques, tactics_hit, alerts } = data.mitre;
  const rows = Math.max(3, Math.min(PER_COLUMN, Math.max(0, ...tactics.map((t) => t.techniques.length))));
  return (
    <Panel
      area="mitre"
      title="MITRE ATT&CK coverage"
      sub={`${techniques} technique${techniques === 1 ? '' : 's'} observed · ${tactics_hit}/14 tactics · ${fmt(alerts)} mapped alerts`}
    >
      <div className="soc-mitre">
        <div className="soc-mitre-grid">
          {tactics.map((t) => {
            const all = open[t.name];
            const list = all ? t.techniques : t.techniques.slice(0, PER_COLUMN);
            return (
              <div key={t.name} className={`soc-tac ${t.count ? 'hit' : ''}`}>
                <h5 title={t.name}>{t.short}</h5>
                <div className="meta">{t.techniques.length} tech · {fmt(t.count)}</div>
                {list.map((x) => <TechCell key={x.id} t={x} onClick={() => onTechnique(x.id)} />)}
                {Array.from({ length: Math.max(0, rows - list.length) }).map((_, i) => <div key={i} className="soc-tech-empty" />)}
                {t.techniques.length > PER_COLUMN && (
                  <button className="soc-more" onClick={() => setOpen({ ...open, [t.name]: !all })}>
                    {all ? 'show less' : `+${t.techniques.length - PER_COLUMN} more`}
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </Panel>
  );
};
