import { schema } from '@osd/config-schema';
import type { IRouter, Logger, OpenSearchDashboardsResponseFactory, OpenSearchDashboardsRequest } from '../../../../src/core/server';
import { API_BASE, LIMITS, SHELLS, RemoteStatus, Shell } from '../../common';
import { RemoteService, RemoteError } from '../services/remote';
import type { ManagerApi } from '../services/manager';
import type { SocBlitzAgentsConfig } from '../index';

const P = `${API_BASE}/remote`;

export interface RemoteRouteDeps {
  router: IRouter;
  logger: Logger;
  config: SocBlitzAgentsConfig;
  remote?: RemoteService;
  manager: ManagerApi;
  forensicsInstalled: boolean;
}

/** Turn service errors into clean JSON errors with the right status. */
export const makeGuard = (logger: Logger) => async (response: OpenSearchDashboardsResponseFactory, fn: () => Promise<unknown>) => {
  try {
    return response.ok({ body: await fn() });
  } catch (e: any) {
    const statusCode = e instanceof RemoteError ? e.statusCode : e?.statusCode ?? 500;
    const message = e?.message ?? String(e);
    if (statusCode >= 500) logger.error(`socblitzAgents: ${message}`);
    return response.customError({ statusCode, body: { message } });
  }
};

/** Who is calling, for audit fields; the security plugin puts the user on the request. */
export const userOf = (request: OpenSearchDashboardsRequest): string => {
  const h = request.headers as Record<string, any>;
  const sec = (request as any).auth?.credentials ?? {};
  return String(h['x-proxy-user'] ?? sec.username ?? sec.user?.username ?? h['securitytenant_user'] ?? 'dashboard-user');
};

export function defineRemoteRoutes({ router, logger, config, remote, manager, forensicsInstalled }: RemoteRouteDeps) {
  const guard = makeGuard(logger);
  const clientIdParam = schema.object({ clientId: schema.string({ minLength: 1 }) });
  const need = (): RemoteService => {
    if (!remote) throw new RemoteError('The socblitzForensics plugin is not installed, so endpoint management is unavailable.', 503);
    if (!remote.available) throw new RemoteError('Digital Forensics is not configured for this dashboard (see Forensics → Setup).', 503);
    return remote;
  };

  router.get({ path: `${P}/status`, validate: false }, async (context, request, response) => {
    const api = manager.available();
    const status: RemoteStatus = {
      available: Boolean(remote?.available),
      reason: !forensicsInstalled ? 'The socblitzForensics plugin is not installed.' : !remote?.available ? 'Digital Forensics API config missing — see Forensics → Setup.' : undefined,
      connected: false,
      artifacts_installed: remote?.artifactStatus.installed ?? false,
      artifacts_error: remote?.artifactStatus.error,
      manager_api: api.ok,
      manager_api_error: api.error,
      scheduler: config.scheduler,
    };
    if (remote?.available) {
      try {
        const info = await remote.serverInfo();
        status.connected = true;
        status.server_version = info.version;
        if (!status.artifacts_installed) {
          await remote.installArtifacts();
          status.artifacts_installed = remote.artifactStatus.installed;
          status.artifacts_error = remote.artifactStatus.error;
        }
      } catch (e: any) {
        status.reason = e?.message ?? String(e);
      }
    }
    return response.ok({ body: status });
  });

  router.get({ path: `${P}/endpoints`, validate: false }, async (context, request, response) =>
    guard(response, () => need().endpoints(context.core.opensearch.client.asCurrentUser))
  );

  router.get({ path: `${P}/clients/{clientId}`, validate: { params: clientIdParam } }, async (context, request, response) =>
    guard(response, () => need().client(request.params.clientId))
  );

  // ---- shell ----------------------------------------------------------
  router.post(
    {
      path: `${P}/clients/{clientId}/exec`,
      validate: {
        params: clientIdParam,
        body: schema.object({
          shell: schema.oneOf(SHELLS.map((s) => schema.literal(s)) as any, { defaultValue: 'auto' }),
          script: schema.string({ maxLength: LIMITS.scriptMaxBytes }),
          timeout_seconds: schema.number({ defaultValue: LIMITS.execTimeoutDefault, min: 10, max: LIMITS.execTimeoutMax }),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, () => {
        logger.info(`socblitzAgents: ${userOf(request)} exec on ${request.params.clientId} (${request.body.shell}, ${request.body.script.length} chars)`);
        return need().exec(request.params.clientId, request.body.shell as Shell, request.body.script, request.body.timeout_seconds);
      })
  );

  const flowParams = schema.object({ clientId: schema.string({ minLength: 1 }), flowId: schema.string({ minLength: 1 }) });
  router.get({ path: `${P}/clients/{clientId}/exec/{flowId}`, validate: { params: flowParams } }, async (context, request, response) =>
    guard(response, () => need().execStatus(request.params.clientId, request.params.flowId))
  );
  router.post({ path: `${P}/clients/{clientId}/exec/{flowId}/cancel`, validate: { params: flowParams } }, async (context, request, response) =>
    guard(response, async () => {
      await need().cancel(request.params.clientId, request.params.flowId);
      return { ok: true };
    })
  );

  // ---- files ----------------------------------------------------------
  router.get(
    { path: `${P}/clients/{clientId}/ls`, validate: { params: clientIdParam, query: schema.object({ path: schema.string({ defaultValue: '/' }) }) } },
    async (context, request, response) => guard(response, () => need().ls(request.params.clientId, request.query.path))
  );

  router.get(
    { path: `${P}/clients/{clientId}/fetch`, validate: { params: clientIdParam, query: schema.object({ path: schema.string({ minLength: 1 }) }) } },
    async (context, request, response) => {
      try {
        logger.info(`socblitzAgents: ${userOf(request)} downloads ${request.query.path} from ${request.params.clientId}`);
        const f = await need().fetch(request.params.clientId, request.query.path);
        return response.ok({
          body: f.data,
          headers: {
            'content-type': 'application/octet-stream',
            'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(f.name)}`,
            'content-length': String(f.data.length),
          },
        });
      } catch (e: any) {
        const statusCode = e instanceof RemoteError ? e.statusCode : 500;
        return response.customError({ statusCode, body: { message: e?.message ?? String(e) } });
      }
    }
  );

  router.post(
    {
      path: `${P}/clients/{clientId}/put`,
      validate: { params: clientIdParam, body: schema.object({ path: schema.string({ minLength: 1 }), content_base64: schema.string({ maxLength: Math.ceil(LIMITS.uploadMaxBytes * 1.4) }) }) },
      options: { body: { maxBytes: LIMITS.uploadMaxBytes * 2 } },
    },
    async (context, request, response) =>
      guard(response, () => {
        logger.info(`socblitzAgents: ${userOf(request)} uploads ${request.body.path} to ${request.params.clientId}`);
        return need().put(request.params.clientId, request.body.path, request.body.content_base64);
      })
  );

  // ---- processes / services ------------------------------------------
  router.get({ path: `${P}/clients/{clientId}/processes`, validate: { params: clientIdParam } }, async (context, request, response) =>
    guard(response, () => need().processes(request.params.clientId))
  );
  router.post(
    { path: `${P}/clients/{clientId}/processes/{pid}/kill`, validate: { params: schema.object({ clientId: schema.string({ minLength: 1 }), pid: schema.number({ min: 1 }) }) } },
    async (context, request, response) =>
      guard(response, () => {
        logger.info(`socblitzAgents: ${userOf(request)} kills pid ${request.params.pid} on ${request.params.clientId}`);
        return need().kill(request.params.clientId, request.params.pid);
      })
  );
  router.get({ path: `${P}/clients/{clientId}/services`, validate: { params: clientIdParam } }, async (context, request, response) =>
    guard(response, () => need().services(request.params.clientId))
  );
  router.post(
    {
      path: `${P}/clients/{clientId}/services/{name}/{action}`,
      validate: {
        params: schema.object({
          clientId: schema.string({ minLength: 1 }),
          // service names: letters, digits and ._-@ (systemd units, Windows short names, launchd labels)
          name: schema.string({ minLength: 1, maxLength: 256, validate: (v) => (/^[A-Za-z0-9_.@:\-]+$/.test(v) ? undefined : 'invalid service name') }),
          action: schema.oneOf([schema.literal('start'), schema.literal('stop'), schema.literal('restart')]),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, () => {
        logger.info(`socblitzAgents: ${userOf(request)} ${request.params.action}s service ${request.params.name} on ${request.params.clientId}`);
        return need().serviceControl(request.params.clientId, request.params.name, request.params.action);
      })
  );

  // ---- monitoring series (per client) ---------------------------------
  router.get(
    { path: `${P}/clients/{clientId}/stats`, validate: { params: clientIdParam, query: schema.object({ hours: schema.number({ defaultValue: 24, min: 1, max: 720 }) }) } },
    async (context, request, response) => guard(response, () => need().series(request.params.clientId, request.query.hours))
  );
}
