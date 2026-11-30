import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, keyStatus, timeAgo, type Device, type NetTest, type State } from './api';

interface Ticket { ticket: string; expires_at: string; station: string; qr?: string }

export function DevicesPage({ state }: { state: State }) {
  const admin = state.user?.role === 'admin';
  const [all, setAll] = useState(false);
  const qc = useQueryClient();
  const devices = useQuery({
    queryKey: ['devices', all],
    queryFn: () => api<Device[]>('GET', all ? 'devices?all=1' : 'devices'),
    refetchInterval: 10_000, // online status and last seen stay fresh
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['devices'] });
  const wake = state.whistle;
  return (
    <>
      {wake && !wake.available && (
        <p className="warn" role="status">
          Wake-on-LAN is unavailable: {wake.reason || 'the Station cannot reach your LAN'}. Run the Station with
          host networking (<code>network_mode: host</code>) to enable Whistle.
        </p>
      )}
      <section className="card">
        <div className="row">
          <h2>Devices</h2>
          {admin && <label className="inline"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> All users</label>}
        </div>
        {devices.isPending && <p className="muted">Loading…</p>}
        {devices.isError && <p className="error" role="alert">{devices.error.message}</p>}
        {devices.data?.length === 0 && <p className="muted">No devices yet. Add one below.</p>}
        <ul className="list">
          {devices.data?.map((d) => <DeviceRow key={d.id} d={d} admin={admin} expiry={state.key_expiry !== false} showOwner={all} canWake={!!wake?.available} onChange={refresh} />)}
        </ul>
      </section>
      <AddDevice />
    </>
  );
}

function DeviceRow({ d, admin, expiry, showOwner, canWake, onChange }: { d: Device; admin: boolean; expiry: boolean; showOwner: boolean; canWake: boolean; onChange: () => void }) {
  const [editing, setEditing] = useState(false);
  // With expiry switched off Station-wide there is nothing to show or renew.
  const keys = expiry ? keyStatus(d.key_expires_at) : ({ state: 'hidden' } as const);
  const renew = useMutation({ mutationFn: () => api('POST', `devices/${d.id}/renew`, {}), onSuccess: onChange });
  const toggleExpiry = useMutation({
    mutationFn: () => api('PUT', `devices/${d.id}/key-expiry`, { enabled: keys.state === 'never' }),
    onSuccess: onChange,
  });
  const [name, setName] = useState(d.name);
  const [mac, setMac] = useState(d.mac ?? '');
  const patch = useMutation({
    mutationFn: () => api('PATCH', `devices/${d.id}`, { name, mac }),
    onSuccess: () => { setEditing(false); onChange(); },
  });
  const revoke = useMutation({ mutationFn: () => api('DELETE', `devices/${d.id}`), onSuccess: onChange });
  const wake = useMutation({ mutationFn: () => api<{ sent: number }>('POST', `devices/${d.id}/wake`, {}) });
  const test = useMutation({ mutationFn: () => api<NetTest>('POST', `devices/${d.id}/test`, {}) });
  const t = test.data;
  return (
    <li className="item">
      <div className="grow">
        <strong>{d.name}</strong>
        {showOwner && <span className="muted"> · {d.owner}</span>}
        <div className="meta">
          <span className={`dot ${d.online ? 'on' : 'off'}`} aria-hidden="true" />
          {d.online ? `Online (${d.connection})` : `Offline · seen ${timeAgo(d.last_seen)}`}
          <span> · {d.mesh_ip}</span>
          <span> · MAC {d.mac || 'not set'}</span>
        </div>
        {keys.state === 'expired' && (
          <p className="warn" role="status">
            This device's keys have expired, so it is disconnected. Renew it to let it reconnect; nothing needs to be done on the device.
          </p>
        )}
        {keys.state === 'soon' && <p className="muted small">Keys expire in {keys.days} day{keys.days === 1 ? '' : 's'}.</p>}
        {keys.state === 'ok' && <p className="muted small">Keys valid for {keys.days} more days.</p>}
        {keys.state === 'never' && <p className="muted small">Keys do not expire.</p>}
        {renew.isError && <p className="error" role="alert">{renew.error.message}</p>}
        {toggleExpiry.isError && <p className="error" role="alert">{toggleExpiry.error.message}</p>}
        {editing && (
          <form className="inline-form" onSubmit={(e) => { e.preventDefault(); patch.mutate(); }}>
            <label className="field"><span>Name</span>
              <input value={name} onChange={(e) => setName(e.target.value)} required /></label>
            <label className="field"><span>MAC address (for Whistle)</span>
              <input value={mac} onChange={(e) => setMac(e.target.value)} placeholder="aa:bb:cc:dd:ee:ff" /></label>
            <div className="actions">
              <button type="submit" disabled={patch.isPending}>Save</button>
              <button type="button" className="ghost" onClick={() => setEditing(false)}>Cancel</button>
            </div>
            {patch.isError && <p className="error" role="alert">{patch.error.message}</p>}
          </form>
        )}
        {test.isPending && <p className="muted small" role="status">Testing the connection…</p>}
        {test.isError && <p className="error" role="alert">{test.error.message}</p>}
        {t && (
          <p className={t.verdict === 'ok' ? 'ok' : t.verdict === 'unreachable' ? 'error' : 'warn'} role="status">
            {t.replies}/{t.sent} replies
            {t.replies > 0 && ` · ${t.rtt_ms.toFixed(1)} ms`}
            {t.path !== 'none' && ` · ${t.path}`}
            {t.last_handshake && ` · handshake ${timeAgo(t.last_handshake)}`}
            . {t.note}
          </p>
        )}
        {wake.isSuccess && <p className="ok" role="status">Wake packet sent. The device can take a minute to boot.</p>}
        {wake.isError && <p className="error" role="alert">{wake.error.message}</p>}
        {revoke.isError && <p className="error" role="alert">{revoke.error.message}</p>}
      </div>
      <div className="actions">
        <button disabled={!canWake || !d.mac || wake.isPending} onClick={() => wake.mutate()}
          title={!d.mac ? 'Add a MAC address first' : !canWake ? 'Whistle is unavailable on this Station' : 'Send Wake-on-LAN'}>Wake</button>
        <button className="ghost" disabled={test.isPending} onClick={() => test.mutate()}
          title="Check the connection between the Station and this device">Test network</button>
        {keys.state !== 'never' && keys.state !== 'hidden' && (
          <button className={keys.state === 'expired' ? '' : 'ghost'} disabled={renew.isPending} onClick={() => renew.mutate()}
            title="Re-authenticate this device: its keys are valid for a fresh period">Renew</button>
        )}
        {admin && keys.state !== 'hidden' && (
          <button className="ghost" disabled={toggleExpiry.isPending} onClick={() => toggleExpiry.mutate()}
            title="Admins can stop a device's keys from expiring, for example a server nobody visits">
            {keys.state === 'never' ? 'Turn expiry on' : 'Turn expiry off'}
          </button>
        )}
        <button className="ghost" onClick={() => setEditing(!editing)}>Edit</button>
        <button className="danger" onClick={() => { if (window.confirm(`Revoke ${d.name}? It loses access immediately.`)) revoke.mutate(); }}>Revoke</button>
      </div>
    </li>
  );
}

function AddDevice() {
  const create = useMutation({ mutationFn: () => api<Ticket>('POST', 'tickets', {}) });
  const t = create.data;
  return (
    <section className="card">
      <h2>Add a device</h2>
      <p>Create a one-time ticket, then run it on the new device. Tickets expire quickly and work once.</p>
      <button onClick={() => create.mutate()} disabled={create.isPending}>New ticket</button>
      {create.isError && <p className="error" role="alert">{create.error.message}</p>}
      {t && (
        <div className="ticket">
          <p>On the new device:</p>
          <pre><code>way join {t.ticket}</code></pre>
          {t.qr && (
            <figure className="qr">
              <img src={t.qr} width={220} height={220} alt="QR code of the ticket, for the Waystation phone app" />
              <figcaption className="muted small">Or scan this with the Waystation phone app.</figcaption>
            </figure>
          )}
          <p className="muted">Expires {new Date(t.expires_at).toLocaleTimeString()}. Station: {t.station}</p>
        </div>
      )}
    </section>
  );
}
