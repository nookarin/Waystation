import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Uppy from '@uppy/core';
import Tus from '@uppy/tus';
import { api, formatBytes, getCsrf, joinPath, parentPath, qs, type Listing } from './api';

interface Progress { name: string; done: number; total: number; error?: string }

/** Resumable uploads (tus) through Uppy. Chunks stay under common proxy body limits. */
function useUploader(onDone: () => void) {
  const [progress, setProgress] = useState<Record<string, Progress>>({});
  const onDoneRef = useRef(onDone);
  onDoneRef.current = onDone;
  const uppy = useMemo(() => {
    const u = new Uppy({ autoProceed: true });
    u.use(Tus, {
      endpoint: new URL('api/lockers/uploads', document.baseURI).href,
      chunkSize: 32 * 1024 * 1024,
      retryDelays: [0, 1000, 3000, 5000, 10000, 20000],
      removeFingerprintOnSuccess: true,
      allowedMetaFields: ['path'],
      headers: () => ({ 'X-CSRF-Token': getCsrf() }),
    });
    return u;
  }, []);
  useEffect(() => {
    const set = (id: string, p: Partial<Progress>) => setProgress((cur) => ({ ...cur, [id]: { ...cur[id]!, ...p } }));
    uppy.on('upload-progress', (f, p) => { if (f) set(f.id, { done: p.bytesUploaded as number, total: (p.bytesTotal as number) || f.size || 0 }); });
    uppy.on('upload-success', (f) => { if (f) { set(f.id, { done: f.size ?? 0 }); onDoneRef.current(); } });
    uppy.on('upload-error', (f, err) => { if (f) set(f.id, { error: err.message }); });
    return () => { uppy.destroy(); };
  }, [uppy]);
  const add = useCallback((files: FileList | File[], dir: string) => {
    for (const file of Array.from(files)) {
      try {
        const id = uppy.addFile({ source: 'board', name: file.name, type: file.type, data: file, meta: { path: joinPath(dir, file.name) } });
        setProgress((cur) => ({ ...cur, [id]: { name: file.name, done: 0, total: file.size } }));
      } catch (e) {
        setProgress((cur) => ({ ...cur, [file.name]: { name: file.name, done: 0, total: file.size, error: (e as Error).message } }));
      }
    }
  }, [uppy]);
  const clear = () => { uppy.cancelAll(); setProgress({}); };
  return { progress, add, clear };
}

export function LockersPage() {
  const [dir, setDir] = useState('/');
  const qc = useQueryClient();
  const listing = useQuery({
    queryKey: ['lockers', dir],
    queryFn: () => api<Listing>('GET', 'lockers/files?' + qs({ path: dir })),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['lockers'] });
  const up = useUploader(refresh);
  const input = useRef<HTMLInputElement>(null);
  const [drag, setDrag] = useState(false);

  const mkdir = useMutation({
    mutationFn: (name: string) => api('POST', 'lockers/folders', { path: joinPath(dir, name) }),
    onSuccess: refresh,
  });
  const move = useMutation({
    mutationFn: (v: { from: string; to: string }) => api('POST', 'lockers/move', v),
    onSuccess: refresh,
  });
  const del = useMutation({
    mutationFn: (p: string) => api('DELETE', 'lockers/files?' + qs({ path: p })),
    onSuccess: refresh,
  });
  const rescan = useMutation({ mutationFn: () => api('POST', 'lockers/rescan', {}), onSuccess: refresh });

  const crumbs = dir === '/' ? [] : dir.slice(1).split('/');
  const err = listing.error ?? mkdir.error ?? move.error ?? del.error;
  const transfers = Object.entries(up.progress);

  return (
    <section className="card"
      onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
      onDragLeave={() => setDrag(false)}
      onDrop={(e) => { e.preventDefault(); setDrag(false); up.add(e.dataTransfer.files, dir); }}
      data-drag={drag}>
      <div className="row">
        <h2>Lockers</h2>
        <span className="muted">
          {listing.data ? `${formatBytes(listing.data.usage.bytes)} in ${listing.data.usage.files} files` : ''}
        </span>
      </div>
      <nav className="crumbs" aria-label="Folder">
        <button className="link" onClick={() => setDir('/')}>Lockers</button>
        {crumbs.map((c, i) => (
          <span key={i}> / <button className="link" onClick={() => setDir('/' + crumbs.slice(0, i + 1).join('/'))}>{c}</button></span>
        ))}
      </nav>
      <div className="actions wrap">
        <button onClick={() => input.current?.click()}>Upload files</button>
        <input ref={input} type="file" multiple hidden onChange={(e) => { if (e.target.files) up.add(e.target.files, dir); e.target.value = ''; }} />
        <button className="ghost" onClick={() => { const n = window.prompt('Folder name'); if (n) mkdir.mutate(n); }}>New folder</button>
        <button className="ghost" onClick={() => rescan.mutate()} title="Pick up files changed outside Waystation">Rescan</button>
        {dir !== '/' && <button className="ghost" onClick={() => setDir(parentPath(dir))}>Up</button>}
      </div>
      <p className="muted small">Drop files here to upload. Large uploads resume if the connection drops.</p>
      {err && <p className="error" role="alert">{err.message}</p>}

      {transfers.length > 0 && (
        <div className="transfers" aria-live="polite">
          {transfers.map(([id, p]) => (
            <div key={id} className="transfer">
              <span className="grow">{p.name}</span>
              {p.error ? <span className="error">{p.error}</span>
                : p.done >= p.total && p.total > 0 ? <span className="ok">Done</span>
                : <progress max={p.total || 1} value={p.done} aria-label={`Uploading ${p.name}`} />}
            </div>
          ))}
          <button className="ghost" onClick={up.clear}>Clear</button>
        </div>
      )}

      {listing.isPending && <p className="muted">Loading…</p>}
      {listing.data?.entries.length === 0 && <p className="muted">This folder is empty.</p>}
      <ul className="list">
        {listing.data?.entries.map((e) => (
          <li key={e.path} className="item">
            <div className="grow">
              {e.is_dir
                ? <button className="link strong" onClick={() => setDir(e.path)}>📁 {e.name}</button>
                : <span>📄 {e.name}</span>}
              <div className="meta">{e.is_dir ? 'Folder' : formatBytes(e.size)} · {new Date(e.mod_time).toLocaleString()}</div>
            </div>
            <div className="actions">
              {!e.is_dir && <a className="button" href={'api/lockers/download?' + qs({ path: e.path })} download>Download</a>}
              <button className="ghost" onClick={() => {
                const n = window.prompt('New name', e.name);
                if (n && n !== e.name) move.mutate({ from: e.path, to: joinPath(parentPath(e.path), n) });
              }}>Rename</button>
              <button className="danger" onClick={() => { if (window.confirm(`Delete ${e.name}?`)) del.mutate(e.path); }}>Delete</button>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
