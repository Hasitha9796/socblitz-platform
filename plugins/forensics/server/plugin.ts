import { Observable } from 'rxjs';
import { first } from 'rxjs/operators';
import {
  PluginInitializerContext,
  CoreSetup,
  CoreStart,
  Plugin,
  Logger,
} from '../../../src/core/server';
import { SocBlitzForensicsPluginSetup, SocBlitzForensicsPluginStart } from './types';
import type { SocBlitzForensicsConfig } from './index';
import { VelociraptorClient } from './velociraptor/client';
import { VqlService } from './services/vql';
import { listWazuhAgents, correlate } from './services/wazuh_agents';
import { defineRoutes } from './routes';

export class SocBlitzForensicsPlugin implements Plugin<SocBlitzForensicsPluginSetup, SocBlitzForensicsPluginStart> {
  private readonly logger: Logger;
  // OSD 2.x (Kibana 7.10 lineage) hands server plugins their config as an
  // observable via config.create(); there is no synchronous config.get().
  private readonly config$: Observable<SocBlitzForensicsConfig>;
  private velociraptor?: VelociraptorClient;

  constructor(initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
    this.config$ = initializerContext.config.create<SocBlitzForensicsConfig>();
  }

  public async setup(core: CoreSetup) {
    this.logger.debug('socblitzForensics: setup');
    const config = await this.config$.pipe(first()).toPromise();
    this.velociraptor = new VelociraptorClient(
      config.apiConfigPath,
      config.orgId,
      config.queryTimeoutSeconds,
      this.logger
    );
    if (!this.velociraptor.isConfigured()) {
      this.logger.warn(
        `socblitzForensics: no Digital Forensics API config at ${config.apiConfigPath} — the Forensics app will show setup instructions until one exists.`
      );
    }
    const vql = new VqlService(this.velociraptor, config.onlineThresholdSeconds);
    defineRoutes({
      router: core.http.createRouter(),
      logger: this.logger,
      config,
      velociraptor: this.velociraptor,
      vql,
    });
    // Shared with socblitzAgents (optional dependency there) — see types.ts.
    return {
      velociraptor: this.velociraptor,
      vql,
      wazuh: {
        listAgents: (client) => listWazuhAgents(client, config.wazuhMonitoringPattern),
        correlate,
      },
    };
  }

  public start(core: CoreStart) {
    this.logger.debug('socblitzForensics: started');
    return {};
  }

  public stop() {
    this.velociraptor?.close();
  }
}
