import { first } from 'rxjs/operators';
import type { Observable } from 'rxjs';
import * as fs from 'fs';
import * as yaml from 'js-yaml';
import { PluginInitializerContext, CoreSetup, CoreStart, Plugin, Logger } from '../../../src/core/server';
import type { SocBlitzSocConfig } from './index';
import { defineRoutes } from './routes';
import { ManagerApi } from './services/manager';
import { OverviewService } from './services/overview';

export class SocBlitzSocPlugin implements Plugin {
  private readonly logger: Logger;
  private readonly config$: Observable<SocBlitzSocConfig>;

  constructor(initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
    this.config$ = initializerContext.config.create<SocBlitzSocConfig>();
  }

  public async setup(core: CoreSetup) {
    const config = await this.config$.pipe(first()).toPromise();
    const pattern = config.alertsPattern || this.patternFromWazuhYml(config.wazuhAppConfigPath) || 'wazuh-alerts-*';
    // Everything the service touches is per request (the caller's scoped
    // client), so unlike UEBA nothing has to wait for the start phase.
    const service = new OverviewService(
      { pattern, casesIndex: config.casesIndex, hq: { lat: config.hqLat, lon: config.hqLon, label: config.hqLabel } },
      new ManagerApi(config.wazuhAppConfigPath),
      this.logger
    );
    defineRoutes({ router: core.http.createRouter(), logger: this.logger, service });
    this.logger.info(`socblitzSoc: alerts pattern ${pattern}`);
  }

  public start(_core: CoreStart) {}
  public stop() {}

  private patternFromWazuhYml(path: string): string | undefined {
    try {
      const doc = yaml.load(fs.readFileSync(path, 'utf8')) as any;
      return typeof doc?.pattern === 'string' && doc.pattern.trim() ? doc.pattern.trim() : undefined;
    } catch { return undefined; }
  }
}
