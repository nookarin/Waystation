import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type RegistrationMode, type State, type User } from './api';

export function UsersPage() {
  const qc = useQueryClient();
  const users = useQuery({ queryKey: ['users'], queryFn: () => api<User[]>('GET', 'users') });
  const invite = useMutation({ mutationFn: () => api<{ invite_code: string; expires_at: string }>('POST', 'invites', {}) });
  const reset = useMutation({
    mutationFn: (v: { id: string; password: string }) => api('POST', `users/${v.id}/password`, { password: v.password }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['users'] }),
  });
  return (
    <>
      <section className="card">
        <h2>Users</h2>
        {users.isError && <p className="error" role="alert">{users.error.message}</p>}
        <ul className="list">
          {users.data?.map((u) => (
            <li key={u.id} className="item">
              <div className="grow">
                <strong>{u.username}</strong> <span className="muted">· {u.role}{u.disabled ? ' · disabled' : ''}</span>
                <div className="meta">Joined {new Date(u.created_at).toLocaleDateString()}</div>
              </div>
              <button className="ghost" onClick={() => {
                const p = window.prompt(`New password for ${u.username} (at least 12 characters). Their sessions end immediately.`);
                if (p) reset.mutate({ id: u.id, password: p });
              }}>Reset password</button>
            </li>
          ))}
        </ul>
        {reset.isError && <p className="error" role="alert">{reset.error.message}</p>}
        {reset.isSuccess && <p className="ok" role="status">Password updated.</p>}
      </section>
      <section className="card">
        <h2>Invite someone</h2>
        <button onClick={() => invite.mutate()} disabled={invite.isPending}>New invite code</button>
        {invite.isError && <p className="error" role="alert">{invite.error.message}</p>}
        {invite.data && (
          <div className="ticket">
            <pre><code>{invite.data.invite_code}</code></pre>
            <p className="muted">Single use. Expires {new Date(invite.data.expires_at).toLocaleString()}.</p>
          </div>
        )}
      </section>
    </>
  );
}

const MODES: [RegistrationMode, string, string][] = [
  ['invite-only', 'Invite only', 'New accounts need an invite code from an admin.'],
  ['closed', 'Closed', 'Nobody can register, even with an invite code.'],
  ['open', 'Open', 'Anyone who can reach this page can create an account. Use only on a trusted network.'],
];

export function SettingsPage({ state }: { state: State }) {
  const qc = useQueryClient();
  const set = useMutation({
    mutationFn: (mode: RegistrationMode) => api('PUT', 'settings/registration', { mode }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['state'] }),
  });
  const [copied, setCopied] = useState(false);
  return (
    <>
      <section className="card">
        <h2>Registration</h2>
        <div className="radios" role="radiogroup" aria-label="Registration mode">
          {MODES.map(([m, label, help]) => (
            <label key={m} className="radio">
              <input type="radio" name="reg" checked={state.registration_mode === m} onChange={() => set.mutate(m)} />
              <span><strong>{label}</strong><small className="muted">{help}</small></span>
            </label>
          ))}
        </div>
        {set.isError && <p className="error" role="alert">{set.error.message}</p>}
      </section>

      <section className="card">
        <h2>Wake-on-LAN (Whistle)</h2>
        {state.whistle?.available
          ? <p className="ok">Available: the Station can reach your LAN.</p>
          : <p className="warn">Unavailable: {state.whistle?.reason || 'unknown reason'}. Run the Station with host networking.</p>}
      </section>

      <section className="card">
        <h2>HTTPS certificate</h2>
        {state.ca_fingerprint ? (
          <>
            <p>The Station serves HTTPS (port 8443 by default) with its own certificate authority. Download it, check that the
              fingerprint matches, and trust it on each device.</p>
            <p><a className="button" href="ca.crt" download>Download CA certificate</a></p>
            <p className="small muted">SHA-256 fingerprint</p>
            <pre className="fp"><code>{state.ca_fingerprint}</code></pre>
            <button className="ghost" onClick={() => { void navigator.clipboard?.writeText(state.ca_fingerprint!).then(() => setCopied(true)); }}>
              {copied ? 'Copied' : 'Copy fingerprint'}
            </button>
            <details>
              <summary>How to trust it</summary>
              <ul>
                <li><strong>Windows:</strong> double-click the file, Install Certificate, Local Machine, "Trusted Root Certification Authorities".</li>
                <li><strong>macOS:</strong> open it in Keychain Access, then set it to "Always Trust".</li>
                <li><strong>Linux:</strong> copy it to <code>/usr/local/share/ca-certificates/</code> and run <code>update-ca-certificates</code>.</li>
                <li><strong>Firefox:</strong> Settings, Privacy &amp; Security, View Certificates, Authorities, Import.</li>
              </ul>
            </details>
          </>
        ) : <p className="muted">HTTPS is not enabled on this Station.</p>}
      </section>
    </>
  );
}

export function RoutesPage() {
  return (
    <section className="card">
      <h2>Routes</h2>
      <p>The default policy applies to every user:</p>
      <ul>
        <li>A user's own devices can reach each other.</li>
        <li>Every device can reach the Station's services.</li>
        <li>Devices of different users cannot reach each other.</li>
      </ul>
      <p className="muted">Custom rules (letting specific users or devices reach specific ports) arrive with a later release.</p>
    </section>
  );
}
