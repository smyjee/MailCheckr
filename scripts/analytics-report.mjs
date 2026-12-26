#!/usr/bin/env node
/**
 * Owner-only analytics report. Reads allowlisted event counts from Workers
 * Analytics Engine using a READ-ONLY API token.
 *
 * Setup: put these in .env.local (git-ignored), or export them:
 *   CF_ACCOUNT_ID=...
 *   CF_API_TOKEN_ANALYTICS_READ=...   (permission: Account Analytics: Read only)
 *   AE_DATASET=mailcheckr_events      (optional)
 *
 * Usage: npm run analytics:report -- --days=30
 *
 * Visit counts from Cloudflare Web Analytics are in the Cloudflare dashboard
 * (Analytics & Logs → Web Analytics).
 */
import { existsSync, readFileSync } from 'node:fs';

function loadEnvFile(path) {
  if (!existsSync(path)) return;
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && !line.trim().startsWith('#') && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
}
loadEnvFile('.env.local');
loadEnvFile('.env');

const account = process.env.CF_ACCOUNT_ID ?? '';
const token = process.env.CF_API_TOKEN_ANALYTICS_READ ?? '';
const dataset = process.env.AE_DATASET || 'mailcheckr_events';
const daysArg = process.argv.find((a) => a.startsWith('--days='));
const days = daysArg ? Number(daysArg.slice(7)) : 30;

if (!/^[a-f0-9]{32}$/i.test(account) || token === '') {
  console.error('Set CF_ACCOUNT_ID (32 hex characters) and CF_API_TOKEN_ANALYTICS_READ in .env.local. See .env.example.');
  process.exit(1);
}
if (!/^[a-z0-9_]+$/i.test(dataset)) {
  console.error('AE_DATASET may only contain letters, digits and underscores.');
  process.exit(1);
}
if (!Number.isInteger(days) || days < 1 || days > 90) {
  console.error('--days must be a whole number from 1 to 90 (Analytics Engine keeps 90 days).');
  process.exit(1);
}

// Values are validated above, so interpolating them into SQL is safe.
const sql = `
  SELECT blob1 AS event, blob2 AS value, SUM(_sample_interval) AS count
  FROM ${dataset}
  WHERE timestamp > NOW() - INTERVAL '${days}' DAY
  GROUP BY event, value
  ORDER BY event, count DESC
  FORMAT JSON`;

const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/analytics_engine/sql`, {
  method: 'POST',
  headers: { authorization: `Bearer ${token}` },
  body: sql,
  signal: AbortSignal.timeout(15_000),
});
if (!res.ok) {
  console.error(`Analytics Engine returned HTTP ${res.status}. Check the token's permission (Account Analytics: Read) and the dataset name.`);
  process.exit(1);
}
const { data = [] } = await res.json();

const labels = {
  check_run: 'Checks run',
  grade_bucket: 'Grades',
  record_copied: 'Records copied',
  ai_explain_used: 'AI explanations',
};
console.log(`MailCheckr events, last ${days} day${days === 1 ? '' : 's'} (sampled counts)\n`);
if (data.length === 0) console.log('No events yet.');
let last = '';
for (const row of data) {
  if (row.event !== last) {
    console.log(labels[row.event] ?? row.event);
    last = row.event;
  }
  console.log(`  ${(row.value || 'total').padEnd(8)} ${String(Math.round(Number(row.count))).padStart(8)}`);
}
