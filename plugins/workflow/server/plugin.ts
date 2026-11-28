import { first } from 'rxjs/operators';
import type { Observable } from 'rxjs';
import { PluginInitializerContext, CoreSetup, CoreStart, Plugin, Logger } from '../../../src/core/server';
import type { SocBlitzWorkflowConfig } from './index';
import type { SocBlitzWorkflowPluginSetup, SocBlitzWorkflowPluginStart, ForensicsContract } from './types';
import { defineRoutes } from './routes';
import { writeGuardedRouter } from './routes/write_guard';
import { Engine } from './services/engine';
import { ManagerApi } from './services/manager';

interface SetupDeps {
  /** Present only when the socblitzForensics plugin is installed (optionalPlugins). */
  socblitzForensics?: ForensicsContract;
}

export class SocBlitzWorkflowPlugin implements Plugin<SocBlitzWorkflowPluginSetup, SocBlitzWorkflowPluginStart, SetupDeps> {
  private readonly logger: Logger;
  private readonly config$: Observable<SocBlitzWorkflowConfig>;
  private config!: SocBlitzWorkflowConfig;
  private forensics?: ForensicsContract;
  private engine?: Engine;

  constructor(initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
    this.config$ = initializerContext.config.create<SocBlitzWorkflowConfig>();
  }

  public async setup(core: CoreSetup, deps: SetupDeps) {
    this.config = await this.config$.pipe(first()).toPromise();
    this.forensics = deps.socblitzForensics;
    if (!this.forensics) this.logger.warn('socblitzWorkflow: socblitzForensics is not installed — isolate / release / evidence steps will fail; everything else works.');
    const router = writeGuardedRouter(core.http.createRouter(), this.config.writeRoles, this.logger);
    // The engine needs the start-phase OpenSearch client; routes resolve it per request (503 until started).
    const engine = (): Engine => {
      if (!this.engine) throw Object.assign(new Error('socblitzWorkflow is still starting'), { statusCode: 503 });
      return this.engine;
    };
    defineRoutes({ router, logger: this.logger, engine, writeRoles: this.config.writeRoles });
    return {};
  }

  public start(core: CoreStart): SocBlitzWorkflowPluginStart {
    const manager = new ManagerApi(this.config.wazuhAppConfigPath, this.logger);
    this.engine = new Engine(core.opensearch.client.asInternalUser, manager, this.forensics, this.logger, {
      scheduler: this.config.scheduler,
      wazuhAppConfigPath: this.config.wazuhAppConfigPath,
      caseServicePath: this.config.caseServicePath,
    });
    this.engine.start().catch((e) => this.logger.error(`socblitzWorkflow: start failed: ${e?.message ?? e}`));
    const engine = this.engine;
    return {
      respond: async (input) => {
        const run = await engine.startAdhoc(input as any);
        return { id: run.id, status: run.status };
      },
      getRun: (id) => engine.getRun(id),
    };
  }

  public stop() { this.engine?.stop(); }
}
