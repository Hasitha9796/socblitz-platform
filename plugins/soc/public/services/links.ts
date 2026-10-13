import type { CoreStart } from '../../../../src/core/public';

/** Rison string literal: '…' with ! and ' escaped. */
const rison = (s: string) => `'${s.replace(/!/g, '!!').replace(/'/g, "!'")}'`;

/**
 * Deep links into Discover for drill-down (an IP, a technique, one alert),
 * scoped to the alerts index pattern when a saved index pattern with that
 * title exists.
 */
export class Links {
  private patternId?: Promise<string | undefined>;
  constructor(private readonly core: CoreStart) {}

  private indexPatternId(title: string): Promise<string | undefined> {
    if (!this.patternId) {
      this.patternId = this.core.savedObjects.client
        .find<{ title: string }>({ type: 'index-pattern', fields: ['title'], perPage: 1000 })
        .then((r) => r.savedObjects.find((o) => o.attributes.title === title)?.id)
        .catch(() => undefined);
    }
    return this.patternId;
  }

  async discover(pattern: string, kql: string, from = 'now-24h') {
    const id = await this.indexPatternId(pattern);
    const meta = id ? `metadata:(indexPattern:${rison(id)},view:discover)` : 'metadata:(view:discover)';
    const hash =
      `#?_a=(discover:(columns:!(_source),isDirty:!f,sort:!()),${meta})` +
      `&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:${from},to:now))` +
      `&_q=(filters:!(),query:(language:kuery,query:${encodeURIComponent(rison(kql))}))`;
    window.open(this.core.http.basePath.prepend(`/app/data-explorer/discover${hash}`), '_blank', 'noopener');
  }
}
