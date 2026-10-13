import { schema } from '@osd/config-schema';
import type { IRouter, Logger } from '../../../../src/core/server';
import { API_BASE, RANGES } from '../../common';
import type { OverviewService } from '../services/overview';

interface Deps { router: IRouter; logger: Logger; service: OverviewService }

export function defineRoutes({ router, logger, service }: Deps) {
  const fail = (response: any, e: any) => {
    const status = e?.statusCode ?? e?.meta?.statusCode ?? 500;
    if (status >= 500) logger.error(`socblitzSoc: ${e?.message ?? e}`);
    return response.customError({ statusCode: status >= 400 && status < 600 ? status : 500, body: { message: e?.message ?? String(e) } });
  };

  router.get(
    {
      path: `${API_BASE}/overview`,
      validate: { query: schema.object({ range: schema.oneOf(RANGES.map((r) => schema.literal(r)) as any, { defaultValue: '24h' }) }) },
    },
    async (context, request, response) => {
      try {
        const os = context.core.opensearch.client;
        return response.ok({ body: await service.overview(os.asCurrentUser, os.asInternalUser, (request.query as any).range) });
      } catch (e) { return fail(response, e); }
    }
  );

  router.get(
    {
      path: `${API_BASE}/stream`,
      validate: {
        query: schema.object({
          min_level: schema.number({ defaultValue: 3, min: 0, max: 16 }),
          size: schema.number({ defaultValue: 60, min: 1, max: 200 }),
        }),
      },
    },
    async (context, request, response) => {
      try {
        const q = request.query as any;
        return response.ok({ body: await service.stream(context.core.opensearch.client.asCurrentUser, q.min_level, q.size) });
      } catch (e) { return fail(response, e); }
    }
  );

  router.get(
    { path: `${API_BASE}/alert`, validate: { query: schema.object({ index: schema.string({ maxLength: 255 }), id: schema.string({ maxLength: 255 }) }) } },
    async (context, request, response) => {
      try {
        const q = request.query as any;
        return response.ok({ body: await service.alert(context.core.opensearch.client.asCurrentUser, q.index, q.id) });
      } catch (e) { return fail(response, e); }
    }
  );
}
