import { schema, TypeOf } from '@osd/config-schema';
import { PluginInitializerContext, PluginConfigDescriptor } from '../../../src/core/server';
import { SocBlitzForensicsPlugin } from './plugin';

// NOTE: OpenSearch Dashboards derives a plugin's config path as
// snake_case(id), so the keys in opensearch_dashboards.yml are
// `socblitz_forensics.*`, not `socblitzForensics.*`.
// Set these in /etc/wazuh-dashboard/opensearch_dashboards.yml, e.g.
//   socblitz_forensics.apiConfigPath: /etc/socblitz/velociraptor/api.config.yaml
//   socblitz_forensics.orgId: ""                      # multi-org servers only
//   socblitz_forensics.wazuhMonitoringPattern: wazuh-monitoring-*
export const configSchema = schema.object({
  enabled: schema.boolean({ defaultValue: true }),
  apiConfigPath: schema.string({ defaultValue: '/etc/socblitz/velociraptor/api.config.yaml' }),
  orgId: schema.string({ defaultValue: '' }),
  wazuhMonitoringPattern: schema.string({ defaultValue: 'wazuh-monitoring-*' }),
  queryTimeoutSeconds: schema.number({ defaultValue: 60, min: 5, max: 600 }),
  /** Seconds since last_seen_at after which a Velociraptor client is shown offline. */
  onlineThresholdSeconds: schema.number({ defaultValue: 300, min: 30 }),
  /** Allow the "VQL console" page to run arbitrary server-side VQL. */
  allowRawVql: schema.boolean({ defaultValue: true }),
});

export type SocBlitzForensicsConfig = TypeOf<typeof configSchema>;

export const config: PluginConfigDescriptor<SocBlitzForensicsConfig> = {
  schema: configSchema,
  exposeToBrowser: { allowRawVql: true },
};

export function plugin(initializerContext: PluginInitializerContext) {
  return new SocBlitzForensicsPlugin(initializerContext);
}

export { SocBlitzForensicsPluginSetup, SocBlitzForensicsPluginStart } from './types';
