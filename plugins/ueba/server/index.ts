import { schema, TypeOf } from '@osd/config-schema';
import type { PluginConfigDescriptor, PluginInitializerContext } from '../../../src/core/server';
import { SocBlitzUebaPlugin } from './plugin';

// Config keys are `socblitz_ueba.*` in opensearch_dashboards.yml (OSD derives the
// path from snake_case(id)). Don't add a key before the plugin is installed.
export const configSchema = schema.object({
  enabled: schema.boolean({ defaultValue: true }),
  /** Alerts index pattern; empty = the `pattern:` of the wazuh plugin's wazuh.yml, else wazuh-alerts-*. */
  alertsPattern: schema.string({ defaultValue: '' }),
  wazuhAppConfigPath: schema.string({ defaultValue: '/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml' }),
  /** Run the scoring engine in this dashboard process (one node only when there are several). */
  scheduler: schema.boolean({ defaultValue: true }),
  /** Entities kept per type on each refresh (the most active ones). */
  maxEntities: schema.number({ defaultValue: 1000, min: 50, max: 10000 }),
  /** Security-plugin roles allowed to change settings/watchlist/acknowledge; everyone else is read-only. */
  writeRoles: schema.arrayOf(schema.string(), { defaultValue: ['all_access'] }),
});
export type SocBlitzUebaConfig = TypeOf<typeof configSchema>;

export const config: PluginConfigDescriptor<SocBlitzUebaConfig> = { schema: configSchema };
export const plugin = (ctx: PluginInitializerContext) => new SocBlitzUebaPlugin(ctx);
export type { SocBlitzUebaPluginSetup, SocBlitzUebaPluginStart } from './types';
