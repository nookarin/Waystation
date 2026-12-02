import { expect, test, type Page, type Route } from '@playwright/test';

// Minimal shape of the /api/state response that the app reads on load.
const state = (overrides: Record<string, unknown> = {}) => ({
  setup_required: false,
  registration_mode: 'closed',
  user: null,
  csrf: 'test-csrf',
  lockers: false,
  ...overrides,
});

const admin = { username: 'alice', role: 'admin' };

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

/** Serves /api/state from a mutable value so tests can change the session mid-test. */
async function mockState(page: Page, initial: unknown) {
  let current = initial;
  await page.route('**/api/state', (route) => json(route, current));
  return { set: (next: unknown) => { current = next; } };
}

test('shows the sign-in page when nobody is logged in', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (err) => errors.push(err.message));

  await mockState(page, state());
  await page.goto('/');

  await expect(page.getByText('Loading the Departures Board')).toBeHidden();
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
  await expect(page.getByText(/Cannot reach the Station/)).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('signing in posts the credentials and loads the dashboard', async ({ page }) => {
  const session = await mockState(page, state());
  let loginBody: unknown = null;
  await page.route('**/api/login', async (route) => {
    loginBody = route.request().postDataJSON();
    session.set(state({ user: admin }));
    await json(route, { ok: true });
  });
  await page.route('**/api/devices', (route) => json(route, []));

  await page.goto('/');
  await page.getByLabel('Username').fill('alice');
  await page.getByLabel('Password').fill('correct horse battery');
  await page.getByRole('button', { name: 'Sign in' }).click();

  await expect(page.getByRole('heading', { name: 'Waystation' })).toBeVisible();
  await expect(page.getByText('alice (admin)')).toBeVisible();
  expect(loginBody).toEqual({ username: 'alice', password: 'correct horse battery' });
});

test('shows the signed-in header, navigation and empty device list', async ({ page }) => {
  await mockState(page, state({ user: admin, lockers: true }));
  await page.route('**/api/devices', (route) => json(route, []));
  await page.goto('/');

  const nav = page.getByRole('navigation', { name: 'Pages' });
  await expect(page.getByRole('heading', { name: 'Waystation' })).toBeVisible();
  await expect(nav.getByRole('link', { name: 'Devices' })).toBeVisible();
  await expect(nav.getByRole('link', { name: 'Users' })).toBeVisible();
  await expect(page.getByText('No devices yet. Add one below.')).toBeVisible();
});

test('lockers page lists files in the root folder', async ({ page }) => {
  await mockState(page, state({ user: admin, lockers: true }));
  await page.route('**/api/devices', (route) => json(route, []));
  await page.route('**/api/lockers/files?*', (route) =>
    json(route, {
      path: '/',
      usage: { bytes: 512, files: 1 },
      entries: [{ name: 'hello.txt', path: '/hello.txt', is_dir: false, size: 512, mod_time: '2026-12-01T00:00:00Z' }],
    }),
  );
  await page.goto('/');

  await page.getByRole('navigation', { name: 'Pages' }).getByRole('link', { name: 'Lockers' }).click();
  await expect(page.getByText('hello.txt')).toBeVisible();
  await expect(page.getByText('512 B in 1 files')).toBeVisible();
});
