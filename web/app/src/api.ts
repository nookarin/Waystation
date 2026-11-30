// Every URL is relative ("api/..."), so the app works at any path prefix.

export type Role = 'admin' | 'user';
export type RegistrationMode = 'closed' | 'invite-only' | 'open';

export interface User {
  id: string;
  username: string;
  role: Role;
  email?: string;
  disabled: boolean;
  created_at: string;
}

export interface State {
  setup_required: boolean;
  registration_mode: RegistrationMode;
  user?: User;
  csrf?: string;
  control_url?: string;
  whistle?: { available: boolean; reason?: string };
  lockers: boolean;
  /** False when the Station runs with device key expiry switched off. */
  key_expiry?: boolean;
  ca_fingerprint?: string;
}

export interface Device {
  id: string;
  name: string;
  owner: string;
  mesh_ip: string;
  mac?: string;
  online: boolean;
  connection: 'direct' | 'relayed' | 'offline';
  last_seen: string;
  created_at: string;
  /** When the device's keys stop working (DEV-5); null if expiry is off for it. */
  key_expires_at: string | null;
}

/** Result of a device's "Test network" (POST devices/{id}/test). */
export interface NetTest {
  path: 'direct' | 'relayed' | 'none';
  endpoint?: string;
  last_handshake?: string;
  sent: number;
  replies: number;
  rtt_ms: number;
  verdict: 'ok' | 'slow' | 'degraded' | 'unreachable';
  control_online: boolean;
  note: string;
}

export type KeyStatus =
  | { state: 'never' }
  | { state: 'ok' | 'soon' | 'expired'; days: number };

const SOON_DAYS = 14;

/** Summarises a device's key expiry for display. "soon" means within two weeks. */
export function keyStatus(expiresAt: string | null | undefined, now: Date = new Date()): KeyStatus {
  if (!expiresAt) return { state: 'never' };
  const ms = new Date(expiresAt).getTime() - now.getTime();
  if (Number.isNaN(ms)) return { state: 'never' };
  if (ms <= 0) return { state: 'expired', days: 0 };
  const days = Math.ceil(ms / 86_400_000);
  return { state: days <= SOON_DAYS ? 'soon' : 'ok', days };
}

export interface Entry {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
  mod_time: string;
}

export interface Usage {
  bytes: number;
  files: number;
  folders: number;
  scanned_at: string;
}

export interface Listing {
  path: string;
  entries: Entry[];
  usage: Usage;
}

let csrfToken = '';
export const setCsrf = (t: string | undefined) => { csrfToken = t ?? ''; };
export const getCsrf = () => csrfToken;

export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message); }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const res = await fetch('api/' + path, {
    method, headers, credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data: unknown = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    const msg = (data as { error?: string } | null)?.error ?? res.statusText;
    throw new ApiError(msg, res.status);
  }
  return data as T;
}

export function qs(params: Record<string, string>): string {
  return new URLSearchParams(params).toString();
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function timeAgo(iso: string, now = Date.now()): string {
  const t = Date.parse(iso);
  if (!t || t < 86_400_000) return 'never';
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

/** Joins a folder path and a name into a Lockers path. */
export function joinPath(dir: string, name: string): string {
  return (dir === '/' ? '' : dir) + '/' + name;
}

export function parentPath(p: string): string {
  const i = p.lastIndexOf('/');
  return i <= 0 ? '/' : p.slice(0, i);
}
