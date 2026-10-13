import React, { useState } from 'react';
import {
  EuiFlexGroup, EuiFlexItem, EuiFieldText, EuiButton, EuiButtonEmpty, EuiInMemoryTable, EuiIcon, EuiLink,
  EuiText, EuiSpacer, EuiBadge, EuiToolTip, EuiFilePicker, EuiConfirmModal,
} from '@elastic/eui';
import type { AgentCtx } from '../agent_detail';
import type { RemoteClient, FileEntry } from '../../../common';
import { LIMITS } from '../../../common';
import { useAsync, ErrorCallout, humanSize, fmtTime } from '../common';

const parent = (p: string, isWin: boolean) => {
  const sep = isWin ? '\\' : '/';
  if (isWin && /^[A-Za-z]:\\?$/.test(p.replace(/\\$/, '') + '\\')) return '/';
  const trimmed = p.replace(/[\\/]+$/, '');
  const idx = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  if (idx <= 0) return isWin ? '/' : '/';
  return trimmed.slice(0, idx) || (isWin ? '/' : '/');
};

const join = (dir: string, name: string, isWin: boolean) => {
  const sep = isWin ? '\\' : '/';
  if (dir === '/' && isWin) return name; // drive letter root
  return dir.replace(/[\\/]+$/, '') + sep + name;
};

export const Files = ({ client, remote, core }: AgentCtx & { client: RemoteClient }) => {
  const isWin = client.os === 'windows';
  const [path, setPath] = useState(isWin ? '/' : '/');
  const [pending, setPending] = useState(path);
  const [upload, setUpload] = useState<File | null>(null);
  const [confirmUpload, setConfirmUpload] = useState(false);
  const [busy, setBusy] = useState(false);
  const { data, error, loading, reload } = useAsync(() => remote.ls(client.client_id, path), [client.client_id, path]);

  const go = (p: string) => { setPath(p); setPending(p); };

  const doUpload = async () => {
    if (!upload) return;
    setBusy(true);
    try {
      const b64 = await new Promise<string>((resolve, reject) => {
        const r = new FileReader();
        r.onload = () => resolve(String(r.result).split(',')[1] ?? '');
        r.onerror = () => reject(new Error('could not read the file'));
        r.readAsDataURL(upload);
      });
      const dest = join(path, upload.name, isWin);
      const res = await remote.put(client.client_id, dest, b64);
      core.notifications.toasts.addSuccess(`Uploaded ${upload.name} (${humanSize(res.size)}) to ${res.path}`);
      setUpload(null);
      reload();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
      setConfirmUpload(false);
    }
  };

  const columns = [
    {
      name: '', width: '28px',
      render: (f: FileEntry) => <EuiIcon type={f.is_dir ? 'folderClosed' : f.is_link ? 'link' : 'document'} color={f.is_dir ? 'primary' : 'subdued'} />,
    },
    {
      field: 'name', name: 'Name', sortable: true,
      render: (name: string, f: FileEntry) =>
        f.is_dir ? <EuiLink onClick={() => go(f.path)}>{name}</EuiLink> : <span>{name}</span>,
    },
    { field: 'size', name: 'Size', width: '110px', sortable: true, render: (s: number, f: FileEntry) => (f.is_dir ? '—' : humanSize(s)) },
    { field: 'mode', name: 'Mode', width: '120px' },
    { field: 'mtime', name: 'Modified', width: '190px', sortable: true, render: (t: string) => (t ? fmtTime(t) : '—') },
    {
      name: 'Actions', width: '110px',
      render: (f: FileEntry) =>
        f.is_dir ? null : (
          <EuiToolTip content={f.size > LIMITS.downloadMaxBytes ? `Too large to download (limit ${humanSize(LIMITS.downloadMaxBytes)})` : 'Download'}>
            <EuiButtonEmpty size="xs" iconType="download" isDisabled={f.size > LIMITS.downloadMaxBytes}
              href={remote.fetchUrl(client.client_id, f.path)} target="_blank">Download</EuiButtonEmpty>
          </EuiToolTip>
        ),
    },
  ];

  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiButtonEmpty size="s" iconType="arrowUp" onClick={() => go(parent(path, isWin))} isDisabled={path === '/'}>Up</EuiButtonEmpty>
        </EuiFlexItem>
        <EuiFlexItem>
          <EuiFieldText value={pending} onChange={(e) => setPending(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && go(pending)} compressed
            prepend={isWin ? 'Path' : 'Path'} placeholder={isWin ? 'C:\\Users' : '/var/log'} />
        </EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" onClick={() => go(pending)} iconType="search">Go</EuiButton></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>Refresh</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem grow={false}><EuiText size="xs" color="subdued">Upload to this folder (≤ {humanSize(LIMITS.uploadMaxBytes)}):</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false} style={{ minWidth: 260 }}>
          <EuiFilePicker compressed display="default" onChange={(files) => setUpload(files?.[0] ?? null)}
            initialPromptText="Choose a file" />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="exportAction" isDisabled={!upload} onClick={() => setConfirmUpload(true)}>Upload</EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} title="Could not list the directory" />
      <EuiText size="xs" color="subdued">{isWin && path === '/' ? 'Drives' : path}{data ? ` · ${data.length} item(s)` : ''}</EuiText>
      <EuiSpacer size="xs" />
      <EuiInMemoryTable
        items={data ?? []}
        loading={loading && !data}
        columns={columns}
        sorting={{ sort: { field: 'name', direction: 'asc' } }}
        pagination={{ initialPageSize: 50, pageSizeOptions: [50, 100, 250] }}
        message={loading ? 'Reading…' : 'Empty'}
      />
      {confirmUpload && upload ? (
        <EuiConfirmModal
          title="Upload file to endpoint?"
          onCancel={() => setConfirmUpload(false)}
          onConfirm={doUpload}
          confirmButtonText="Upload"
          cancelButtonText="Cancel"
          isLoading={busy}
        >
          <p><strong>{upload.name}</strong> ({humanSize(upload.size)}) will be written to <code>{join(path, upload.name, isWin)}</code>, overwriting any file already there.</p>
        </EuiConfirmModal>
      ) : null}
    </>
  );
};
