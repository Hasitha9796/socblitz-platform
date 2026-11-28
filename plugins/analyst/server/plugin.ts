import { first } from 'rxjs/operators';
import type { Observable } from 'rxjs';
import { PluginInitializerContext, CoreSetup, CoreStart, Plugin, Logger } from '../../../src/core/server';
import type { SocBlitzAnalystConfig } from './index';
import type { SocBlitzAnalystPluginSetup, SocBlitzAnalystPluginStart } from './types';
import { defineRoutes } from './routes';
import { writeGuardedRouter } from './routes/write_guard';
import { Engine } from './services/engine';
import { ManagerApi } from './services/manager';
import type { WorkflowContract } from './services/response';

/** socblitzWorkflow is optional: without it, investigations still run but approved actions can't execute. */
interface StartDeps { socblitzWorkflow?: WorkflowContract }

export class SocBlitzAnalystPlugin implements Plugin<SocBlitzAnalystPluginSetup, SocBlitzAnalystPluginStart, {}, StartDeps> {
  private readonly logger: Logger;
  private readonly config$: Observable<SocBlitzAnalystConfig>;
  private config!: SocBlitzAnalystConfig;
  private engine?: Engine;

  constructor(initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
    this.config$ = initializerContext.config.create<SocBlitzAnalystConfig>();
  }

  public async setup(core: CoreSetup) {
    this.config = await this.config$.pipe(first()).toPromise();
    const router = writeGuardedRouter(core.http.createRouter(), this.config.writeRoles, this.logger);
    // The engine needs the start-phase OpenSearch client; routes resolve it per request (503 until started).
    const engine = (): Engine => {
      if (!this.engine) throw Object.assign(new Error('socblitzAnalyst is still starting'), { statusCode: 503 });
      return this.engine;
    };
    defineRoutes({ router, logger: this.logger, engine, writeRoles: this.config.writeRoles });
    return {};
  }

  public start(core: CoreStart, deps: StartDeps = {}) {
    const workflows = deps.socblitzWorkflow && typeof deps.socblitzWorkflow.respond === 'function' ? deps.socblitzWorkflow : undefined;
    if (!workflows) this.logger.warn('socblitzAnalyst: socblitzWorkflow 1.0.6+ not found — proposed containment cannot be executed (investigations still run)');
    const manager = new ManagerApi(this.config.wazuhAppConfigPath, this.logger);
    this.engine = new Engine(core.opensearch.client.asInternalUser, manager, this.logger, {
      scheduler: this.config.scheduler,
      wazuhAppConfigPath: this.config.wazuhAppConfigPath,
      caseServicePath: this.config.caseServicePath,
      workflows: () => workflows,
    });
    this.engine.start().catch((e) => this.logger.error(`socblitzAnalyst: start failed: ${e?.message ?? e}`));
    return {};
  }

  public stop() { this.engine?.stop(); }
}
