import type { HttpSetup } from '../../../../src/core/public';
import type { Agent, Group } from '../../common';

/**
 * Talks to the Wazuh manager API through the wazuh plugin's own /api/request
 * proxy — the same path the stock UI uses. That means this app inherits the
 * API host that is already configured and the logged-in user's permissions,
 * and no second set of credentials exists anywhere.
 */
export class WazuhApi {
  private apiId: string | null = null;
  private authed = false;

  constructor(private readonly http: HttpSetup) {}

  /**
   * The proxy will not talk to the manager until this browser session has a
   * Wazuh API token, which /api/login mints and stores in the session. The
   * stock UI does the same on load; without it every /api/request is a 401.
   */
  private async login(force = false): Promise<void> {
    const id = await this.hostId();
    await this.http.post('/api/login', { body: JSON.stringify({ idHost: id, force }) });
    this.authed = true;
  }

  /** Id of the configured API host; resolved once and cached. */
  async hostId(): Promise<string> {
    if (this.apiId) return this.apiId;
    const hosts = await this.http.get<any>('/hosts/apis');
    const list = Array.isArray(hosts) ? hosts : hosts?.data ?? [];
    if (!list.length) {
      throw new Error(
        'No Wazuh API host is configured for this dashboard, so agents and groups cannot be read. ' +
          'Configure one under Server management > API configuration.'
      );
    }
    this.apiId = String(list[0].id ?? list[0].manager ?? 'default');
    return this.apiId;
  }

  async request<T = any>(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body: any = {}): Promise<T> {
    const id = await this.hostId();
    const call = async () => {
      // The proxy returns the manager's own envelope, {data: {...}, error: 0}
      // — or a bare string for raw=true reads. Callers want that envelope, so
      // it is passed through untouched; `error` is 0 on success.
      const res = await this.http.post<any>('/api/request', {
        body: JSON.stringify({ id, method, path, body }),
      });
      if (res && typeof res === 'object' && res.error) {
        throw new Error(res.message || `Wazuh API error ${res.error}`);
      }
      return res as T;
    };
    try {
      if (!this.authed) await this.login();
      return await call();
    } catch (e: any) {
      const status = e?.body?.statusCode ?? e?.response?.status;
      // The API token expires on its own schedule; mint a fresh one once
      // before giving up, rather than making the operator reload the page.
      if (status === 401) {
        try {
          await this.login(true);
          return await call();
        } catch (retry: any) {
          throw new Error(retry?.body?.message ?? retry?.message ?? String(retry));
        }
      }
      throw new Error(e?.body?.message ?? e?.message ?? String(e));
    }
  }

  // ---- agents ------------------------------------------------------------
  async agents(params: { limit?: number; search?: string; status?: string } = {}): Promise<{ items: Agent[]; total: number }> {
    // "+name" must be percent-encoded: a literal + decodes to a space and the
    // API then rejects the sort field.
    const q: string[] = [`limit=${params.limit ?? 500}`, 'sort=%2Bname'];
    if (params.search) q.push(`search=${encodeURIComponent(params.search)}`);
    if (params.status) q.push(`status=${encodeURIComponent(params.status)}`);
    const r = await this.request('GET', `/agents?${q.join('&')}`);
    return { items: r?.data?.affected_items ?? [], total: r?.data?.total_affected_items ?? 0 };
  }

  async agent(id: string): Promise<Agent | undefined> {
    const r = await this.request('GET', `/agents?agents_list=${encodeURIComponent(id)}`);
    return r?.data?.affected_items?.[0];
  }

  // ---- inventory (syscollector) ------------------------------------------
  /**
   * One syscollector table of an agent: os | hardware | packages | ports |
   * processes | netiface | netaddr | netproto | hotfixes. The manager pages
   * at 500; everything is fetched so the table can be searched locally.
   */
  async inventory(id: string, kind: string, params: { search?: string; limit?: number } = {}): Promise<{ items: any[]; total: number }> {
    const limit = Math.min(params.limit ?? 5000, 5000);
    const items: any[] = [];
    let total = 0;
    for (let offset = 0; offset < limit; offset += 500) {
      const qs = [`limit=${Math.min(500, limit - offset)}`, `offset=${offset}`];
      if (params.search) qs.push(`search=${encodeURIComponent(params.search)}`);
      const r = await this.request('GET', `/syscollector/${encodeURIComponent(id)}/${kind}?${qs.join('&')}`);
      const page: any[] = r?.data?.affected_items ?? [];
      total = r?.data?.total_affected_items ?? page.length;
      items.push(...page);
      if (!page.length || items.length >= total) break;
    }
    return { items, total };
  }

  /**
   * Fleet-wide inventory search: the same syscollector table for many
   * agents, a few in flight at a time. Returns rows tagged with the agent.
   */
  async inventoryAcross(agents: Agent[], kind: string, search: string, onProgress?: (done: number) => void): Promise<Array<{ agent: Agent; item: any }>> {
    const out: Array<{ agent: Agent; item: any }> = [];
    let next = 0;
    let done = 0;
    const worker = async () => {
      while (next < agents.length) {
        const agent = agents[next++];
        try {
          const { items } = await this.inventory(agent.id, kind, { search, limit: 500 });
          for (const item of items) out.push({ agent, item });
        } catch {
          /* an agent that never reported inventory simply contributes nothing */
        }
        onProgress?.(++done);
      }
    };
    await Promise.all(Array.from({ length: Math.min(6, agents.length) }, worker));
    return out;
  }

  async deleteAgents(ids: string[]): Promise<void> {
    await this.request('DELETE', `/agents?agents_list=${ids.join(',')}&status=all&older_than=0s`);
  }

  async restartAgents(ids: string[]): Promise<void> {
    await this.request('PUT', `/agents/restart?agents_list=${ids.join(',')}`);
  }

  /** Registration key used by the "enrol with a key" flow. */
  async agentKey(id: string): Promise<string> {
    const r = await this.request('GET', `/agents/${id}/key`);
    return r?.data?.affected_items?.[0]?.key ?? '';
  }

  // ---- groups ------------------------------------------------------------
  async groups(): Promise<Group[]> {
    const r = await this.request('GET', '/groups?limit=500&sort=%2Bname');
    return (r?.data?.affected_items ?? []).map((g: any) => ({
      name: g.name,
      count: g.count ?? 0,
      mergedSum: g.mergedSum,
      configSum: g.configSum,
    }));
  }

  async createGroup(name: string): Promise<void> {
    await this.request('POST', '/groups', { group_id: name });
  }

  async deleteGroup(name: string): Promise<void> {
    await this.request('DELETE', `/groups?groups_list=${encodeURIComponent(name)}`);
  }

  async groupAgents(name: string): Promise<Agent[]> {
    const r = await this.request('GET', `/groups/${encodeURIComponent(name)}/agents?limit=500`);
    return r?.data?.affected_items ?? [];
  }

  /**
   * The group's agent.conf as XML text. raw=true returns the file verbatim;
   * without it the API returns its own parsed structure, which is no use for
   * editing. (The /files/agent.conf/xml variant 404s on 4.14.)
   */
  async groupConfiguration(name: string): Promise<string> {
    const r = await this.request<any>('GET', `/groups/${encodeURIComponent(name)}/files/agent.conf?raw=true`);
    if (typeof r === 'string') return r;
    const item = r?.data?.affected_items?.[0];
    if (typeof item === 'string') return item;
    return item?.['agent.conf'] ?? r?.data?.contents ?? '';
  }

  /**
   * Replace the group's agent.conf. The manager validates the XML and
   * rejects the whole file if it is malformed, which is what we want:
   * a half-applied config would be worse than a rejected one.
   */
  async setGroupConfiguration(name: string, xml: string): Promise<void> {
    // The proxy only sets an XML content type when the payload is
    // { body: <string>, origin: 'xmleditor' }; a bare string makes it fail
    // before it ever reaches the manager.
    await this.request('PUT', `/groups/${encodeURIComponent(name)}/configuration`, {
      body: xml,
      origin: 'xmleditor',
    });
  }

  async assignAgents(group: string, ids: string[]): Promise<void> {
    await this.request('PUT', `/agents/group?group_id=${encodeURIComponent(group)}&agents_list=${ids.join(',')}&force_single_group=false`);
  }

  async unassignAgent(group: string, id: string): Promise<void> {
    await this.request('DELETE', `/agents/${id}/group/${encodeURIComponent(group)}`);
  }

  // ---- manager -----------------------------------------------------------
  async managerInfo(): Promise<{ version?: string; name?: string }> {
    const r = await this.request('GET', '/manager/info');
    const i = r?.data?.affected_items?.[0] ?? {};
    return { version: i.version, name: i.name };
  }
}
