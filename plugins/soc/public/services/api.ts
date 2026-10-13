import type { HttpSetup } from '../../../../src/core/public';
import { API_BASE, Overview, Range, Stream } from '../../common';

export class SocApi {
  constructor(private readonly http: HttpSetup) {}
  private get<T>(path: string, query?: Record<string, string | number>) {
    return this.http.get<T>(path, query ? { query } : undefined).catch((e: any) => {
      throw new Error(e?.body?.message ?? e?.message ?? String(e));
    });
  }
  overview = (range: Range) => this.get<Overview>(`${API_BASE}/overview`, { range });
  stream = (minLevel: number, size = 60) => this.get<Stream>(`${API_BASE}/stream`, { min_level: minLevel, size });
  alert = (index: string, id: string) => this.get<any>(`${API_BASE}/alert`, { index, id });
}
