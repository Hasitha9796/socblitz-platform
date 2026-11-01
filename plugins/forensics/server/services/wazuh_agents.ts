/*
 * Wazuh agents, read straight from the indexer's wazuh-monitoring-* index
 * (the Wazuh dashboard writes one status document per agent every few
 * minutes). Going to the index instead of the Wazuh API keeps this plugin
 * free of any dependency on the wazuh plugin's API-host configuration and
 * credentials — the OSD OpenSearch client with the caller's own session is
 * enough, and the security plugin's index permissions still apply.
 */
import type { OpenSearchClient } from '../../../../src/core/server';
import type { WazuhAgent, VrClient, Endpoint } from '../../common';

const str = (v: unknown): string => (v === undefined || v === null ? '' : String(v));

export async function listWazuhAgents(client: OpenSearchClient, pattern: string): Promise<WazuhAgent[]> {
  const res = await client.search({
    index: pattern,
    ignore_unavailable: true,
    allow_no_indices: true,
    size: 0,
    body: {
      query: { range: { timestamp: { gte: 'now-7d' } } },
      aggs: {
        agents: {
          terms: { field: 'id', size: 10000 },
          aggs: { latest: { top_hits: { size: 1, sort: [{ timestamp: { order: 'desc' } }] } } },
        },
      },
    },
  } as any);
  const buckets: any[] = (res.body as any)?.aggregations?.agents?.buckets ?? [];
  return buckets
    .map((b) => b.latest?.hits?.hits?.[0]?._source)
    .filter((src) => src && str(src.id) !== '000')
    .map((src) => ({
      id: str(src.id),
      name: str(src.name),
      ip: str(src.ip),
      status: str(src.status),
      os_name: str(src.os?.name),
      os_platform: str(src.os?.platform),
      version: str(src.version),
      last_keepalive: str(src.lastKeepAlive),
      group: Array.isArray(src.group) ? src.group.map(String) : src.group ? [str(src.group)] : [],
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

const shortHost = (h: string) => h.trim().toLowerCase().split('.')[0];
const bareIp = (ip: string) => ip.trim().replace(/:\d+$/, '').replace(/\/\d+$/, '');

/**
 * Join Wazuh agents with Digital Forensics clients. A Wazuh agent's name is its
 * hostname unless the operator chose otherwise, so hostname wins, then the
 * FQDN's first label, then the last IP either side reported.
 */
export function correlate(agents: WazuhAgent[], clients: VrClient[]): Endpoint[] {
  const byHost = new Map<string, VrClient[]>();
  const byIp = new Map<string, VrClient[]>();
  const push = (m: Map<string, VrClient[]>, k: string, c: VrClient) => {
    if (!k) return;
    const list = m.get(k) ?? [];
    list.push(c);
    m.set(k, list);
  };
  for (const c of clients) {
    push(byHost, shortHost(c.hostname), c);
    if (shortHost(c.fqdn) !== shortHost(c.hostname)) push(byHost, shortHost(c.fqdn), c);
    push(byIp, bareIp(c.last_ip), c);
  }

  const used = new Set<string>();
  const endpoints: Endpoint[] = [];
  for (const a of agents) {
    const name = shortHost(a.name);
    let vr: VrClient | undefined;
    let match: Endpoint['match'] = 'none';
    const hostHits = (byHost.get(name) ?? []).filter((c) => !used.has(c.client_id));
    if (hostHits.length) {
      vr = hostHits.sort((x, y) => y.last_seen_at - x.last_seen_at)[0];
      match = shortHost(vr.hostname) === name ? 'hostname' : 'fqdn';
    } else {
      const ip = bareIp(a.ip);
      const ipHits = ip && ip !== 'any' ? (byIp.get(ip) ?? []).filter((c) => !used.has(c.client_id)) : [];
      if (ipHits.length) {
        vr = ipHits.sort((x, y) => y.last_seen_at - x.last_seen_at)[0];
        match = 'ip';
      }
    }
    if (vr) used.add(vr.client_id);
    endpoints.push({ key: `wazuh:${a.id}`, hostname: a.name, wazuh: a, velociraptor: vr, match });
  }
  for (const c of clients) {
    if (used.has(c.client_id)) continue;
    endpoints.push({ key: `vr:${c.client_id}`, hostname: c.hostname || c.fqdn || c.client_id, velociraptor: c, match: 'none' });
  }
  return endpoints.sort((x, y) => x.hostname.localeCompare(y.hostname));
}
