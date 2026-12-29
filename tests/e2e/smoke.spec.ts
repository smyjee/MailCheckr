import { expect, test } from '@playwright/test';
import { routeDoh } from '../helpers/dohRoute';

// The real checker runs in the browser; only Cloudflare DoH is answered from fixtures.

test('checks a domain, shows fixes with copy buttons and technical details', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const calls = await routeDoh(page, 'weak');
  const otherRequests: string[] = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (u.hostname !== 'localhost' && u.hostname !== 'cloudflare-dns.com') otherRequests.push(u.origin);
  });
  await page.goto('/');
  await expect(page.getByRole('heading', { level: 1 })).toContainText('pretending to be you');

  // Client-side validation blocks internal names without calling the API
  await page.getByLabel('Your domain').fill('printer.local');
  await page.getByRole('button', { name: 'Check my domain' }).click();
  await expect(page.locator('#domain-error')).toContainText('cannot be checked');
  expect(calls).toHaveLength(0);

  await page.getByLabel('Your domain').fill('https://Fixture-Weak.com/contact');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { name: 'Results for fixture-weak.com' })).toBeFocused();
  expect(calls.map((u) => new URL(u).searchParams.get('name'))).toContain('fixture-weak.com');
  expect(calls.every((u) => u.startsWith('https://cloudflare-dns.com/dns-query?'))).toBe(true);
  expect(otherRequests).toEqual([]);
  // The domain is never put in the page URL
  expect(page.url()).not.toContain('fixture-weak');
  await expect(page.locator('.grade-letter')).toHaveText('D');
  await expect(page.getByRole('status')).toContainText('grade D');

  const dmarc = page.locator('[data-finding="dmarc-monitor-only"]');
  await expect(dmarc).toContainText('Fix now');
  await dmarc.getByRole('button', { name: 'Copy value' }).click();
  await expect(page.getByRole('status')).toContainText('Copied the value');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@fixture-weak.com');

  const details = page.locator('details.technical');
  await expect(details.locator('pre').first()).toBeHidden();
  await details.locator('summary').click();
  await expect(details.getByText('_dmarc.fixture-weak.com TXT')).toBeVisible();
});

test('renders hostile DNS values as inert text', async ({ page }) => {
  await routeDoh(page, 'hostile');
  let dialogs = 0;
  page.on('dialog', (d) => {
    dialogs++;
    void d.dismiss();
  });
  await page.goto('/');
  await page.getByLabel('Your domain').fill('fixture-hostile.com');
  await page.getByRole('button', { name: 'Check my domain' }).click();
  await expect(page.locator('.grade-letter')).toBeVisible();
  await page.locator('details.technical summary').click();
  await expect(page.locator('#results').getByText('<script>alert(1)</script>', { exact: false })).toBeVisible();
  expect(await page.locator('#results img, #results script, #results svg, #results iframe').count()).toBe(0);
  expect(dialogs).toBe(0);
});

test('theme toggle switches and remembers dark mode', async ({ page }) => {
  await page.goto('/');
  const toggle = page.locator('#theme-toggle');
  const before = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
  await toggle.click();
  const after = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
  expect(after).not.toBe(before);
  await page.reload();
  expect(await page.evaluate(() => document.documentElement.getAttribute('data-theme'))).toBe(after);
});

test('explains clearly when Cloudflare DNS is blocked', async ({ page }) => {
  await page.route('https://cloudflare-dns.com/**', (route) => route.abort('blockedbyclient'));
  await page.goto('/');
  await page.getByLabel('Your domain').fill('fixture-good.com');
  await page.getByRole('button', { name: 'Check my domain' }).click();
  await expect(page.getByRole('status')).toContainText('Could not reach Cloudflare DNS');
  await expect(page.locator('#results')).toBeHidden();
});
