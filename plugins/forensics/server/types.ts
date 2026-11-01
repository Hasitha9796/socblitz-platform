import type { IRouter, Logger, OpenSearchClient } from '../../../src/core/server';
import type { SocBlitzForensicsConfig } from './index';
import type { VelociraptorClient } from './velociraptor/client';
import type { VqlService } from './services/vql';
import type { WazuhAgent, VrClient, Endpoint } from '../common';

/**
 * What other dashboard plugins get from `plugins.socblitzForensics` in their
 * server-side setup(): the one Digital Forensics API connection this dashboard
 * holds, the VQL operations built on it, and the Wazuh-agent join. socblitzAgents
 * uses this for its Remote / Scripts / Monitoring features so there is a
 * single API identity and gRPC channel to the server, owned here.
 */
export interface SocBlitzForensicsPluginSetup {
  velociraptor: VelociraptorClient;
  vql: VqlService;
  wazuh: {
    /** Wazuh agents as seen in wazuh-monitoring-* through the given client. */
    listAgents(client: OpenSearchClient): Promise<WazuhAgent[]>;
    correlate(agents: WazuhAgent[], clients: VrClient[]): Endpoint[];
  };
}
// eslint-disable-next-line @typescript-eslint/no-empty-interface
export interface SocBlitzForensicsPluginStart {}

export interface RouteDeps {
  router: IRouter;
  logger: Logger;
  config: SocBlitzForensicsConfig;
  velociraptor: VelociraptorClient;
  vql: VqlService;
}
