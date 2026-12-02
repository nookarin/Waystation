import { expect, test, type Route } from '@playwright/test';

const signedOut = { setup_required: false, registration_mode: 'closed', user: null, csrf: 'test-csrf', lockers: false };

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

test('a wrong password shows the server error and stays on sign-in', async ({ page }) => {
  await page.route('**/api/state', (route) => json(route, signedOut));
  await page.route('**/api/login', (route) => json(route, { error: 'invalid username or password' }, 401));

  await page.goto('/');
  await page.getByLabel('Username').fill('alice');
  await page.getByLabel('Password').fill('wrong password');
  await page.getByRole('button', { name: 'Sign in' }).click();

  await expect(page.getByRole('alert')).toHaveText('invalid username or password');
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
});

test('the Station being unreachable shows a clear message', async ({ page }) => {
  await page.route('**/api/state', (route) => json(route, { error: 'upstream down' }, 502));

  await page.goto('/');
  await expect(page.getByRole('alert')).toContainText('Cannot reach the Station');
});
