/**
 * Generates README screenshots from fixture data. Skipped unless
 * SCREENSHOTS=1, so the normal smoke run stays fast:
 *   SCREENSHOTS=1 npx playwright test screenshots --trace off
 */
import { test } from '@playwright/test';
import { checkFixture } from '../helpers/run';

test.skip(!process.env.SCREENSHOTS, 'Set SCREENSHOTS=1 to regenerate README screenshots.');

for (const scheme of ['light', 'dark'] as const) {
  test(`results screenshot (${scheme})`, async ({ page }) => {
    const { report } = await checkFixture('weak', 'fixture-weak.com');
    await page.route('**/api/check?**', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(report) }));
    await page.emulateMedia({ colorScheme: scheme });
    await page.setViewportSize({ width: 1100, height: 1500 });
    await page.goto('/');
    await page.getByLabel('Your domain').fill('fixture-weak.com');
    await page.getByRole('button', { name: 'Check my domain' }).click();
    await page.locator('.grade-letter').waitFor();
    await page.locator('#results').screenshot({ path: `docs/screenshots/results-${scheme}.png` });
    if (scheme === 'light') await page.locator('.hero').screenshot({ path: 'docs/screenshots/home-light.png' });
  });
}

test('mobile screenshot', async ({ page }) => {
  const { report } = await checkFixture('bad', 'fixture-bad.com');
  await page.route('**/api/check?**', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(report) }));
  await page.setViewportSize({ width: 390, height: 1400 });
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.goto('/');
  await page.getByLabel('Your domain').fill('fixture-bad.com');
  await page.getByRole('button', { name: 'Check my domain' }).click();
  await page.locator('.grade-letter').waitFor();
  await page.screenshot({ path: 'docs/screenshots/mobile-dark.png' });
});
