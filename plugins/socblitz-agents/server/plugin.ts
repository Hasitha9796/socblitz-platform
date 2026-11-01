import { first } from 'rxjs/operators';
import type { Observable } from 'rxjs';
import { PluginInitializerContext, CoreSetup, CoreStart, Plugin, Logger } from '../../../src/core/server';
import type { SocBlitzAgentsConfig } from './index';
import { SocBlitzAgentsPluginSetup, SocBlitzAgentsPluginStart, ForensicsContract } from './types';
import { defineRoutes } from './routes';
import { writeGuardedRouter } from './routes/write_guard';
import { defineRemoteRoutes } from './routes/remote';
import { defineAutomationRoutes } from './routes/automation';
import { RemoteService } from './services/remote';
import { ManagerApi } from './services/manager';
import { Store } from './services/store';
import { JobService } from './services/jobs';
import { MonitorService } from './services/monitor';
import { seedScriptTemplates } from './services/script_templates';

interface SetupDeps {
  /** Present only when the socblitzForensics plugin is installed (optionalPlugins). */
  socblitzForensics?: ForensicsContract;
}

export class SocBlitzAgentsPlugin implements Plugin<SocBlitzAgentsPluginSetup, SocBlitzAgentsPluginStart, SetupDeps> {
  private readonly logger: Logger;
  // OSD 2.x hands server plugins their config as an observable.
  private readonly config$: Observable<SocBlitzAgentsConfig>;
  private config!: SocBlitzAgentsConfig;
  private remote?: RemoteService;
  private forensics?: ForensicsContract;
  private jobs?: JobService;
  private monitor?: MonitorService;
  private manager!: ManagerApi;

  constructor(initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
    this.config$ = initializerContext.config.create<SocBlitzAgentsConfig>();
  }

  public async setup(core: CoreSetup, deps: SetupDeps) {
    this.config = await this.config$.pipe(first()).toPromise();
    const router = writeGuardedRouter(core.http.createRouter(), this.config.writeRoles, this.logger);
    defineRoutes({ router, logger: this.logger, config: this.config });

    this.manager = new ManagerApi(this.config.wazuhAppConfigPath, this.logger);
    this.forensics = deps.socblitzForensics;
    if (this.forensics) {
      this.remote = new RemoteService(this.forensics, this.config.remoteWaitSeconds, this.logger);
    } else {
      this.logger.warn('socblitzAgents: socblitzForensics is not installed — remote shell, files, processes, services, scripts and monitoring are disabled.');
    }
    defineRemoteRoutes({ router, logger: this.logger, config: this.config, remote: this.remote, manager: this.manager, forensicsInstalled: Boolean(this.forensics) });

    // Scripts/jobs/monitoring need the indexer client, which only exists at
    // start(); the routes resolve the services per request.
    defineAutomationRoutes({
      router,
      logger: this.logger,
      svc: () => {
        if (!this.jobs || !this.monitor) throw Object.assign(new Error('socblitzAgents is still starting'), { statusCode: 503 });
        return { jobs: this.jobs, monitor: this.monitor };
      },
    });
    return {};
  }

  public start(core: CoreStart) {
    const internal = core.opensearch.client.asInternalUser;
    const store = new Store(internal, this.logger);
    this.jobs = new JobService(store, this.manager, this.remote, this.forensics, internal, this.logger);
    this.monitor = new MonitorService(store, this.manager, this.remote, this.forensics, internal, this.logger);

    // Don't block dashboard start on the indexer or the Digital Forensics server;
    // both are retried lazily on first use if this fails.
    store
      .ensureIndices()
      .then(() => seedScriptTemplates(store, this.logger))
      .catch((e) => this.logger.warn(`socblitzAgents: indices not ready yet: ${e?.message ?? e}`));
    if (this.remote?.available) {
      this.remote.installArtifacts().catch((e) => this.logger.warn(`socblitzAgents: artifact registration failed: ${e?.message ?? e}`));
    }
    if (this.config.scheduler) {
      this.jobs.start(this.config.schedulerIntervalSeconds);
      this.monitor.start(Math.max(30, this.config.schedulerIntervalSeconds));
    } else {
      this.logger.info('socblitzAgents: scheduler disabled on this node (socblitz_agents.scheduler: false)');
    }
    return {};
  }

  public stop() {
    this.jobs?.stop();
    this.monitor?.stop();
  }
}
