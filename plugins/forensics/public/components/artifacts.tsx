import React, { useState } from 'react';
import { EuiInMemoryTable, EuiBadge, EuiLink, EuiFlyout, EuiFlyoutHeader, EuiFlyoutBody, EuiTitle, EuiText, EuiSpacer, EuiCodeBlock, EuiDescriptionList } from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout } from './common';
import type { VrArtifact } from '../../common';

export const Artifacts = ({ api }: AppDeps) => {
  const { data, error, loading } = useAsync(() => api.artifacts(), []);
  const [open, setOpen] = useState<VrArtifact | null>(null);
  const detail = useAsync(() => (open ? api.artifact(open.name) : Promise.resolve(undefined)), [open?.name]);

  return (
    <>
      <EuiText size="s" color="subdued">
        Every artifact the Digital Forensics server knows — built-in and custom. Click one to read what it collects and which parameters it takes; run it from an endpoint page or as a hunt.
      </EuiText>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      <EuiInMemoryTable<VrArtifact>
        items={data ?? []}
        itemId="name"
        loading={loading}
        search={{
          box: { incremental: true, placeholder: 'Search artifacts…' },
          filters: [
            {
              type: 'field_value_selection',
              field: 'type',
              name: 'Type',
              multiSelect: 'or',
              options: Array.from(new Set((data ?? []).map((a) => a.type))).map((t) => ({ value: t })),
            },
          ],
        }}
        pagination={{ initialPageSize: 25, pageSizeOptions: [25, 50, 100] }}
        sorting={{ sort: { field: 'name', direction: 'asc' } }}
        columns={[
          { field: 'name', name: 'Artifact', sortable: true, render: (n: string, a) => <EuiLink onClick={() => setOpen(a)}>{n}</EuiLink> },
          { field: 'type', name: 'Type', sortable: true, width: '90px', render: (t: string) => <EuiBadge color="hollow">{t}</EuiBadge> },
          { field: 'description', name: 'Description', truncateText: true, render: (d: string) => d.split('\n')[0].slice(0, 160) },
          { field: 'parameters', name: 'Params', width: '70px', align: 'right', render: (p: any[]) => p.length },
          { field: 'built_in', name: 'Source', width: '90px', render: (b: boolean) => (b ? 'built-in' : <EuiBadge color="primary">custom</EuiBadge>) },
        ]}
      />
      {open ? (
        <EuiFlyout onClose={() => setOpen(null)} size="m" ownFocus>
          <EuiFlyoutHeader hasBorder>
            <EuiTitle size="m">
              <h2>{open.name}</h2>
            </EuiTitle>
            <EuiText size="s" color="subdued">
              {open.type} · {open.author || 'unknown author'} · {open.sources_count} source{open.sources_count === 1 ? '' : 's'}
            </EuiText>
          </EuiFlyoutHeader>
          <EuiFlyoutBody>
            <EuiText size="s" style={{ whiteSpace: 'pre-wrap' }}>
              {open.description || 'No description.'}
            </EuiText>
            <EuiSpacer size="m" />
            {open.parameters.length ? (
              <>
                <EuiTitle size="xs">
                  <h3>Parameters</h3>
                </EuiTitle>
                <EuiSpacer size="s" />
                <EuiDescriptionList
                  compressed
                  type="column"
                  listItems={open.parameters.map((p) => ({
                    title: p.name,
                    description: `${p.description || ''}${p.default ? ` (default: ${p.default})` : ''}` || '—',
                  }))}
                />
                <EuiSpacer size="m" />
              </>
            ) : null}
            <EuiTitle size="xs">
              <h3>Definition</h3>
            </EuiTitle>
            <EuiSpacer size="s" />
            <ErrorCallout error={detail.error} />
            <EuiCodeBlock language="yaml" fontSize="s" paddingSize="s" overflowHeight={600} isCopyable>
              {detail.data ? (typeof detail.data.raw === 'string' ? detail.data.raw : JSON.stringify(detail.data, null, 2)) : 'Loading…'}
            </EuiCodeBlock>
          </EuiFlyoutBody>
        </EuiFlyout>
      ) : null}
    </>
  );
};
