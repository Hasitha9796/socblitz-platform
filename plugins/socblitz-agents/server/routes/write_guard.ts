import type { IRouter, Logger, RequestHandlerContext, OpenSearchDashboardsRequest } from '../../../../src/core/server';

/**
 * Every mutating route of this plugin (remote exec, file upload, kill,
 * service control, scripts, jobs, monitor settings) acts on endpoints with
 * the plugin's own credentials, so the security plugin's index permissions
 * never see it. This wraps a router so that POST/PUT/DELETE require the
 * caller to hold one of `socblitz_agents.writeRoles` (security-plugin roles or
 * backend roles, as reported by /_plugins/_security/authinfo); GET is
 * untouched. Without the security plugin (authinfo 404/400) everyone writes.
 */
export function writeGuardedRouter(router: IRouter, writeRoles: string[], logger: Logger): IRouter {
  const allow = new Set(writeRoles);
  const canWrite = async (context: RequestHandlerContext, request: OpenSearchDashboardsRequest): Promise<boolean> => {
    if (allow.has('*')) return true;
    try {
      const { body } = await context.core.opensearch.client.asCurrentUser.transport.request({
        method: 'GET',
        path: '/_plugins/_security/authinfo',
      });
      const roles: string[] = [...((body as any).roles ?? []), ...((body as any).backend_roles ?? [])];
      const ok = roles.some((r) => allow.has(r));
      if (!ok) logger.info(`socblitzAgents: ${(body as any).user_name} denied write on ${request.route.method.toUpperCase()} ${request.route.path}`);
      return ok;
    } catch (e: any) {
      const status = e?.statusCode ?? e?.meta?.statusCode;
      if (status === 404 || status === 400) return true; // security plugin not installed / disabled
      logger.warn(`socblitzAgents: could not resolve caller roles (${e?.message ?? e}); denying write`);
      return false;
    }
  };
  const wrap = (method: 'post' | 'put' | 'delete') => (route: any, handler: any) =>
    (router as any)[method](route, async (context: RequestHandlerContext, request: OpenSearchDashboardsRequest, response: any) => {
      if (!(await canWrite(context, request))) {
        return response.forbidden({ body: { message: `Read-only access: this action needs one of the roles ${writeRoles.join(', ')}.` } });
      }
      return handler(context, request, response);
    });
  // Router's get/post/... are own properties (arrow closures over the real
  // instance), so a shallow copy keeps registering on the real router.
  return { ...router, post: wrap('post'), put: wrap('put'), delete: wrap('delete') } as unknown as IRouter;
}
