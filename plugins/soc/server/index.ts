import { schema, TypeOf } from '@osd/config-schema';
import type { PluginConfigDescriptor, PluginInitializerContext } from '../../../src/core/server';
import { SocBlitzSocPlugin } from './plugin';

// Config keys are `socblitz_soc.*` in opensearch_dashboards.yml (OSD derives the
// path from snake_case(id)). Don't add a key before the plugin is installed.
export const configSchema = schema.object({
  enabled: schema.boolean({ defaultValue: true }),
  /** Alerts index pattern; empty = the `pattern:` of the wazuh plugin's wazuh.yml, else wazuh-alerts-*. */
  alertsPattern: schema.string({ defaultValue: '' }),
  wazuhAppConfigPath: schema.string({ defaultValue: '/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml' }),
  /** Case management cases index (open-case KPI); missing index = KPI hidden. */
  casesIndex: schema.string({ defaultValue: 'wazuh-case-management-cases' }),
  /** Where attack-map arcs land: the protected site. */
  hqLabel: schema.string({ defaultValue: 'Sydney HQ' }),
  hqLat: schema.number({ defaultValue: -33.8678, min: -90, max: 90 }),
  hqLon: schema.number({ defaultValue: 151.2073, min: -180, max: 180 }),
});
export type SocBlitzSocConfig = TypeOf<typeof configSchema>;

export const config: PluginConfigDescriptor<SocBlitzSocConfig> = { schema: configSchema };
export const plugin = (ctx: PluginInitializerContext) => new SocBlitzSocPlugin(ctx);
