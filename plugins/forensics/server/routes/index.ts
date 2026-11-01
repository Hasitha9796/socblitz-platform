import { schema } from '@osd/config-schema';
import type { OpenSearchDashboardsResponseFactory } from '../../../../src/core/server';
import { API_BASE, ForensicsStatus } from '../../common';
import type { RouteDeps } from '../types';
import { VelociraptorError } from '../velociraptor/client';
import { listWazuhAgents, correlate } from '../services/wazuh_agents';

const P = API_BASE;

export function defineRoutes({ router, logger, config, velociraptor, vql }: RouteDeps) {

  /** Run a handler, turning Digital Forensics/transport errors into clean JSON errors. */
  const guard = async (response: OpenSearchDashboardsResponseFactory, fn: () => Promise<unknown>) => {
    try {
      return response.ok({ body: await fn() });
    } catch (e: any) {
      const statusCode = e instanceof VelociraptorError ? e.statusCode : e?.statusCode ?? 500;
      const message = e?.message ?? String(e);
      if (statusCode >= 500) logger.error(`socblitzForensics: ${message}`);
      return response.customError({ statusCode, body: { message } });
    }
  };

  const clientIdParam = schema.object({ clientId: schema.string({ minLength: 1 }) });
  const flowParams = schema.object({
    clientId: schema.string({ minLength: 1 }),
    flowId: schema.string({ minLength: 1 }),
  });
  const huntIdParam = schema.object({ huntId: schema.string({ minLength: 1 }) });
  const stringMap = schema.recordOf(schema.string(), schema.string(), { defaultValue: {} });

  // ---- status ---------------------------------------------------------
  router.get({ path: `${P}/status`, validate: false }, async (context, request, response) => {
    const status: ForensicsStatus = {
      configured: velociraptor.isConfigured(),
      connected: false,
      api_config_path: velociraptor.configPath,
      api_endpoint: velociraptor.endpoint(),
    };
    if (!status.configured) return response.ok({ body: status });
    try {
      const [info, clients, hunts] = await Promise.all([
        vql.serverInfo(),
        vql.searchClients('', 20000),
        vql.listHunts(500),
      ]);
      status.connected = true;
      status.server_version = info.version;
      status.server_name = info.hostname;
      status.clients_total = clients.length;
      status.clients_online = clients.filter((c) => c.online).length;
      status.hunts_running = hunts.filter((h) => h.state === 'RUNNING').length;
    } catch (e: any) {
      status.error = e?.message ?? String(e);
    }
    return response.ok({ body: status });
  });

  // ---- endpoints (Wazuh agents ⨝ Digital Forensics clients) ----------------
  router.get({ path: `${P}/endpoints`, validate: false }, async (context, request, response) =>
    guard(response, async () => {
      const osClient = context.core.opensearch.client.asCurrentUser;
      const [agents, clients] = await Promise.all([
        listWazuhAgents(osClient, config.wazuhMonitoringPattern).catch((e) => {
          logger.warn(`socblitzForensics: could not read Wazuh agents from ${config.wazuhMonitoringPattern}: ${e.message}`);
          return [];
        }),
        velociraptor.isConfigured() ? vql.searchClients('', 20000) : Promise.resolve([]),
      ]);
      const endpoints = correlate(agents, clients);
      return {
        endpoints,
        summary: {
          wazuh_agents: agents.length,
          velociraptor_clients: clients.length,
          both: endpoints.filter((e) => e.wazuh && e.velociraptor).length,
          wazuh_only: endpoints.filter((e) => e.wazuh && !e.velociraptor).length,
          velociraptor_only: endpoints.filter((e) => !e.wazuh && e.velociraptor).length,
        },
      };
    })
  );

  // ---- clients --------------------------------------------------------
  router.get(
    {
      path: `${P}/clients`,
      validate: { query: schema.object({ search: schema.string({ defaultValue: '' }) }) },
    },
    async (context, request, response) => guard(response, () => vql.searchClients(request.query.search))
  );

  router.get({ path: `${P}/clients/{clientId}`, validate: { params: clientIdParam } }, async (context, request, response) =>
    guard(response, async () => {
      const client = await vql.getClient(request.params.clientId);
      if (!client) throw Object.assign(new Error(`Client ${request.params.clientId} not found`), { statusCode: 404 });
      return client;
    })
  );

  router.post(
    {
      path: `${P}/clients/{clientId}/labels`,
      validate: {
        params: clientIdParam,
        body: schema.object({
          labels: schema.arrayOf(schema.string({ minLength: 1 }), { minSize: 1 }),
          op: schema.oneOf([schema.literal('set'), schema.literal('remove')], { defaultValue: 'set' }),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, async () => {
        await vql.setLabels(request.params.clientId, request.body.labels, request.body.op);
        return vql.getClient(request.params.clientId);
      })
  );

  router.post(
    {
      path: `${P}/clients/{clientId}/quarantine`,
      validate: {
        params: clientIdParam,
        body: schema.object({
          enable: schema.boolean({ defaultValue: true }),
          message: schema.maybe(schema.string()),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, async () => {
        const client = await vql.getClient(request.params.clientId);
        if (!client) throw Object.assign(new Error(`Client ${request.params.clientId} not found`), { statusCode: 404 });
        return vql.quarantine(client, request.body.enable, request.body.message);
      })
  );

  // ---- flows ----------------------------------------------------------
  router.get({ path: `${P}/clients/{clientId}/flows`, validate: { params: clientIdParam } }, async (context, request, response) =>
    guard(response, () => vql.listFlows(request.params.clientId))
  );

  router.post(
    {
      path: `${P}/clients/{clientId}/flows`,
      validate: {
        params: clientIdParam,
        body: schema.object({
          artifacts: schema.arrayOf(schema.string({ minLength: 1 }), { minSize: 1 }),
          parameters: stringMap,
          timeout: schema.number({ defaultValue: 600, min: 10, max: 86400 }),
          maxRows: schema.number({ defaultValue: 1000000, min: 1 }),
          urgent: schema.boolean({ defaultValue: false }),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, () =>
        vql.collect(request.params.clientId, request.body.artifacts, request.body.parameters, {
          timeout: request.body.timeout,
          maxRows: request.body.maxRows,
          urgent: request.body.urgent,
        })
      )
  );

  router.get({ path: `${P}/clients/{clientId}/flows/{flowId}`, validate: { params: flowParams } }, async (context, request, response) =>
    guard(response, async () => {
      const flow = await vql.getFlow(request.params.clientId, request.params.flowId);
      if (!flow) throw Object.assign(new Error(`Flow ${request.params.flowId} not found`), { statusCode: 404 });
      return flow;
    })
  );

  router.post({ path: `${P}/clients/{clientId}/flows/{flowId}/cancel`, validate: { params: flowParams } }, async (context, request, response) =>
    guard(response, async () => {
      await vql.cancelFlow(request.params.clientId, request.params.flowId);
      return { ok: true };
    })
  );

  router.get(
    {
      path: `${P}/clients/{clientId}/flows/{flowId}/results`,
      validate: {
        params: flowParams,
        query: schema.object({
          artifact: schema.string({ defaultValue: '' }),
          limit: schema.number({ defaultValue: 1000, min: 1, max: 20000 }),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, async () => {
        let artifact = request.query.artifact;
        if (!artifact) {
          const flow = await vql.getFlow(request.params.clientId, request.params.flowId);
          artifact = flow?.raw?.artifacts_with_results?.[0] ?? flow?.artifacts?.[0] ?? '';
          if (!artifact) return { columns: [], rows: [], total: 0, log: 'This flow has no results yet.' };
        }
        return { artifact, ...(await vql.flowResults(request.params.clientId, request.params.flowId, artifact, request.query.limit)) };
      })
  );

  router.get({ path: `${P}/clients/{clientId}/flows/{flowId}/logs`, validate: { params: flowParams } }, async (context, request, response) =>
    guard(response, () => vql.flowLogs(request.params.clientId, request.params.flowId))
  );

  router.get({ path: `${P}/clients/{clientId}/flows/{flowId}/uploads`, validate: { params: flowParams } }, async (context, request, response) =>
    guard(response, () => vql.flowUploads(request.params.clientId, request.params.flowId))
  );

  // ---- artifacts ------------------------------------------------------
  router.get(
    { path: `${P}/artifacts`, validate: { query: schema.object({ search: schema.string({ defaultValue: '' }) }) } },
    async (context, request, response) => guard(response, () => vql.listArtifacts(request.query.search))
  );

  router.get(
    { path: `${P}/artifacts/{name}`, validate: { params: schema.object({ name: schema.string({ minLength: 1 }) }) } },
    async (context, request, response) =>
      guard(response, async () => {
        const a = await vql.getArtifact(request.params.name);
        if (!a) throw Object.assign(new Error(`Artifact ${request.params.name} not found`), { statusCode: 404 });
        return a;
      })
  );

  // ---- hunts ----------------------------------------------------------
  router.get({ path: `${P}/hunts`, validate: false }, async (context, request, response) => guard(response, () => vql.listHunts()));

  router.post(
    {
      path: `${P}/hunts`,
      validate: {
        body: schema.object({
          description: schema.string({ minLength: 1 }),
          artifacts: schema.arrayOf(schema.string({ minLength: 1 }), { minSize: 1 }),
          parameters: stringMap,
          includeLabels: schema.arrayOf(schema.string(), { defaultValue: [] }),
          excludeLabels: schema.arrayOf(schema.string(), { defaultValue: [] }),
          os: schema.maybe(schema.oneOf([schema.literal('windows'), schema.literal('linux'), schema.literal('darwin')])),
          expiresHours: schema.number({ defaultValue: 168, min: 1, max: 24 * 365 }),
          pause: schema.boolean({ defaultValue: false }),
        }),
      },
    },
    async (context, request, response) => guard(response, () => vql.createHunt(request.body))
  );

  router.post(
    {
      path: `${P}/hunts/{huntId}/{action}`,
      validate: {
        params: schema.object({
          huntId: schema.string({ minLength: 1 }),
          action: schema.oneOf([schema.literal('stop'), schema.literal('start')]),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, async () => {
        await vql.updateHunt(request.params.huntId, request.params.action);
        return { ok: true };
      })
  );

  router.get(
    {
      path: `${P}/hunts/{huntId}/results`,
      validate: {
        params: huntIdParam,
        query: schema.object({
          artifact: schema.string({ defaultValue: '' }),
          limit: schema.number({ defaultValue: 1000, min: 1, max: 20000 }),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, async () => {
        let artifact = request.query.artifact;
        if (!artifact) {
          const hunt = (await vql.listHunts(500)).find((h) => h.hunt_id === request.params.huntId);
          artifact = hunt?.artifacts?.[0] ?? '';
          if (!artifact) throw Object.assign(new Error(`Hunt ${request.params.huntId} not found`), { statusCode: 404 });
        }
        return { artifact, ...(await vql.huntResults(request.params.huntId, artifact, request.query.limit)) };
      })
  );

  router.get({ path: `${P}/hunts/{huntId}/flows`, validate: { params: huntIdParam } }, async (context, request, response) =>
    guard(response, () => vql.huntFlows(request.params.huntId))
  );

  // ---- raw VQL (server-side, admin console) ----------------------------
  router.post(
    {
      path: `${P}/vql`,
      validate: {
        body: schema.object({
          vql: schema.string({ minLength: 1, maxLength: 20000 }),
          env: stringMap,
          maxRows: schema.number({ defaultValue: 1000, min: 1, max: 20000 }),
        }),
      },
    },
    async (context, request, response) =>
      guard(response, async () => {
        if (!config.allowRawVql) {
          throw Object.assign(new Error('The VQL console is disabled (socblitzForensics.allowRawVql: false)'), { statusCode: 403 });
        }
        return vql.raw(request.body.vql, request.body.env, request.body.maxRows);
      })
  );
}
