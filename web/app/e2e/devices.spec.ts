import { expect, test, type Page, type Route } from '@playwright/test';

const admin = { username: 'alice', role: 'admin' };
const signedIn = { setup_required: false, registration_mode: 'closed', user: admin, csrf: 'test-csrf', lockers: false };

const FAR_FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';

const device = (overrides: Record<string, unknown> = {}) => ({
  id: 'dev-1',
  name: 'Laptop',
  owner: 'alice',
  mesh_ip: '100.64.0.2',
  mac: 'aa:bb:cc:dd:ee:ff',
  online: true,
  connection: 'direct',
  last_seen: new Date().toISOString(),
  created_at: '2026-11-01T00:00:00Z',
  key_expires_at: FAR_FUTURE,
  ...overrides,
});

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

async function openDevices(page: Page, devices: unknown[]) {
  await page.route('**/api/state', (route) => json(route, signedIn));
  await page.route('**/api/devices', (route) => json(route, devices));
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Devices' })).toBeVisible();
}

test('lists a device with its status, mesh address and MAC', async ({ page }) => {
  await openDevices(page, [device()]);

  const row = page.getByRole('listitem').filter({ hasText: 'Laptop' });
  await expect(row.getByText('Online (direct)')).toBeVisible();
  await expect(row.getByText('100.64.0.2')).toBeVisible();
  await expect(row.getByText('MAC aa:bb:cc:dd:ee:ff')).toBeVisible();
});

test('Wake is disabled for a device with no MAC address', async ({ page }) => {
  await openDevices(page, [device({ mac: undefined })]);

  const row = page.getByRole('listitem').filter({ hasText: 'Laptop' });
  await expect(row.getByRole('button', { name: 'Wake' })).toBeDisabled();
  await expect(row.getByRole('button', { name: 'Wake' })).toHaveAttribute('title', 'Add a MAC address first');
});

test('Test network posts to the device and reports the result', async ({ page }) => {
  await openDevices(page, [device()]);
  let called = false;
  await page.route('**/api/devices/dev-1/test', async (route) => {
    called = true;
    await json(route, {
      path: 'direct', sent: 3, replies: 3, rtt_ms: 12.4, verdict: 'ok', note: 'Connection is healthy.',
    });
  });

  const row = page.getByRole('listitem').filter({ hasText: 'Laptop' });
  await row.getByRole('button', { name: 'Test network' }).click();

  await expect(row.getByRole('status').filter({ hasText: '3/3 replies' })).toBeVisible();
  await expect(row.getByRole('status').filter({ hasText: '12.4 ms' })).toBeVisible();
  expect(called).toBe(true);
});

test('a device with expired keys shows a warning and a Renew button', async ({ page }) => {
  await openDevices(page, [device({ online: false, connection: 'offline', key_expires_at: PAST })]);

  const row = page.getByRole('listitem').filter({ hasText: 'Laptop' });
  await expect(row.getByText(/keys have expired/)).toBeVisible();
  await expect(row.getByRole('button', { name: 'Renew' })).toBeVisible();
});

test('revoking asks for confirmation and then deletes the device', async ({ page }) => {
  await openDevices(page, [device()]);
  let deleted = false;
  await page.route('**/api/devices/dev-1', async (route) => {
    if (route.request().method() === 'DELETE') {
      deleted = true;
      await route.fulfill({ status: 204, body: '' });
    } else {
      await route.fallback();
    }
  });

  page.once('dialog', (dialog) => {
    expect(dialog.message()).toContain('Revoke Laptop?');
    void dialog.accept();
  });
  const row = page.getByRole('listitem').filter({ hasText: 'Laptop' });
  await row.getByRole('button', { name: 'Revoke' }).click();

  await expect.poll(() => deleted).toBe(true);
});
