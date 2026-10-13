import { first } from 'rxjs/operators';
import type { Observable } from 'rxjs';
import * as fs from 'fs';
import * as yaml from 'js-yaml';
import { PluginInitializerContext, CoreSetup, CoreStart, Plugin, Logger } from '../../../src/core/server';
import type { SocBlitzUebaConfig } from './index';
import type { SocBlitzUebaPluginSetup, SocBlitzUebaPluginStart } from './types';
import { defineRoutes } from './routes';
import { writeGuardedRouter } from './routes/write_guard';
import { Engine } from './services/engine';
import { ManagerApi } from './services/manager';

export class SocBlitzUebaPlugin implements Plugin<SocBlitzUebaPluginSetup, SocBlitzUebaPluginStart> {
  private readonly logger: Logger;
  private readonly config$: Observable<SocBlitzUebaConfig>;
  private config!: SocBlitzUebaConfig;
  private engine?: Engine;

  constructor(initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
    this.config$ = initializerContext.config.create<SocBlitzUebaConfig>();
  }

  public async setup(core: CoreSetup) {
    this.config = await this.config$.pipe(first()).toPromise();
    const router = writeGuardedRouter(core.http.createRouter(), this.config.writeRoles, this.logger);
    // The engine needs the start-phase OpenSearch client, routes are defined
    // at setup: hand them a stand-in that resolves to the engine once started.
    const self = this;
    const lazy = new Proxy({}, {
      get(_t, prop) {
        if (!self.engine) throw Object.assign(new Error('UEBA engine is still starting'), { statusCode: 503 });
        const v = (self.engine as any)[prop];
        return typeof v === 'function' ? v.bind(self.engine) : v;
      },
    }) as Engine;
    defineRoutes({ router, logger: this.logger, engine: lazy, writeRoles: this.config.writeRoles });
    return {};
  }

  public start(core: CoreStart) {
    const pattern = this.config.alertsPattern || this.patternFromWazuhYml() || 'wazuh-alerts-*';
    const manager = new ManagerApi(this.config.wazuhAppConfigPath, this.logger);
    this.engine = new Engine(core.opensearch.client.asInternalUser, manager, this.logger, { pattern, scheduler: this.config.scheduler, maxEntities: this.config.maxEntities });
    this.engine.start().catch((e) => this.logger.error(`socblitzUeba: start failed: ${e?.message ?? e}`));
    this.logger.info(`socblitzUeba: started (alerts pattern ${pattern}, scheduler ${this.config.scheduler ? 'on' : 'off'})`);
    return {};
  }

  public stop() { this.engine?.stop(); }

  private patternFromWazuhYml(): string | undefined {
    try {
      const doc = yaml.load(fs.readFileSync(this.config.wazuhAppConfigPath, 'utf8')) as any;
      return typeof doc?.pattern === 'string' && doc.pattern.trim() ? doc.pattern.trim() : undefined;
    } catch { return undefined; }
  }
}
