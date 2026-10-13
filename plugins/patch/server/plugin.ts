import { first } from 'rxjs/operators';
import type { Observable } from 'rxjs';
import { PluginInitializerContext, CoreSetup, CoreStart, Plugin, Logger } from '../../../src/core/server';
import type { SocBlitzPatchConfig } from './index';
import type { SocBlitzPatchPluginSetup, SocBlitzPatchPluginStart, ForensicsContract } from './types';
import { defineRoutes, Services } from './routes';
import { writeGuardedRouter } from './routes/write_guard';
import { Engine } from './services/engine';
import { JobService } from './services/jobs';
import { ManagerApi } from './services/manager';
import { RemoteService } from './services/remote';

interface SetupDeps {
  /** Present only when the socblitzForensics plugin is installed (optionalPlugins). */
  socblitzForensics?: ForensicsContract;
}

export class SocBlitzPatchPlugin implements Plugin<SocBlitzPatchPluginSetup, SocBlitzPatchPluginStart, SetupDeps> {
  private readonly logger: Logger;
  private readonly config$: Observable<SocBlitzPatchConfig>;
  private config!: SocBlitzPatchConfig;
  private forensics?: ForensicsContract;
  private remote?: RemoteService;
  private engine?: Engine;
  private jobs?: JobService;

  constructor(initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
    this.config$ = initializerContext.config.create<SocBlitzPatchConfig>();
  }

  public async setup(core: CoreSetup, deps: SetupDeps) {
    this.config = await this.config$.pipe(first()).toPromise();
    this.forensics = deps.socblitzForensics;
    if (this.forensics) this.remote = new RemoteService(this.forensics, this.logger);
    else this.logger.warn('socblitzPatch: socblitzForensics is not installed — endpoint scans, patching and reboots are disabled; vulnerability views still work.');
    const router = writeGuardedRouter(core.http.createRouter(), this.config.writeRoles, this.logger);
    // The engine needs the start-phase OpenSearch client; routes are defined
    // now, so they resolve the services per request (503 until started).
    const svc = (): Services => {
      if (!this.engine || !this.jobs) throw Object.assign(new Error('socblitzPatch is still starting'), { statusCode: 503 });
      return { engine: this.engine, jobs: this.jobs, remote: this.remote };
    };
    defineRoutes({ router, logger: this.logger, svc, writeRoles: this.config.writeRoles });
    return {};
  }

  public start(core: CoreStart) {
    const manager = new ManagerApi(this.config.wazuhAppConfigPath, this.logger);
    this.engine = new Engine(core.opensearch.client.asInternalUser, manager, this.remote, this.forensics, this.logger, { scheduler: this.config.scheduler, vulnPattern: this.config.vulnPattern, concurrency: this.config.concurrency });
    this.jobs = new JobService(this.engine.store, this.engine, this.remote, this.config.concurrency, this.logger);
    const jobs = this.jobs;
    this.engine.onScanDue = async () => {
      await jobs.startRun({ kind: 'scan', targets: { mode: 'all', groups: [], agents: [] }, trigger: 'engine', startedBy: 'scheduler' });
    };
    this.engine.start().catch((e) => this.logger.error(`socblitzPatch: start failed: ${e?.message ?? e}`));
    if (this.config.scheduler) this.jobs.start(30);
    this.logger.info(`socblitzPatch: started (scheduler ${this.config.scheduler ? 'on' : 'off'}, forensics ${this.remote ? 'present' : 'absent'})`);
    return {};
  }

  public stop() { this.engine?.stop(); this.jobs?.stop(); }
}
