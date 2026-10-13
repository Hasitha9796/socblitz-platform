import type { HttpSetup } from '../../../../src/core/public';
import { API_BASE, PackagesResponse } from '../../common';

/** The SocBlitz Agent packages this deployment has available (served by our own
 *  server route, which just reads the build output directory). */
export class PackagesApi {
  constructor(private readonly http: HttpSetup) {}

  packages = () => this.http.get<PackagesResponse>(`${API_BASE}/packages`);
  manager = () => this.http.get<{ address: string }>(`${API_BASE}/manager`);
}
