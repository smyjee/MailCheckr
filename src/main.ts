import './styles.css';
import { validateDomain, validateSelector } from './core/domain';
import type { Report } from './core/report';
import { initBeacon, track } from './ui/analytics';
import { ApiError, fetchExplanation, fetchReport } from './ui/api';
import { config } from './ui/config';
import { copyText } from './ui/copy';
import { $, clear, el } from './ui/dom';
import { renderReport } from './ui/render';
import { initTheme } from './ui/theme';
import { getTurnstileToken } from './ui/turnstile';

initTheme();
initBeacon();

const form = $('check-form') as HTMLFormElement;
const domainInput = $('domain') as HTMLInputElement;
const selectorInput = $('selector') as HTMLInputElement;
const button = $('check-button') as HTMLButtonElement;
const domainError = $('domain-error');
const status = $('status');
const results = $('results');
const resultsTitle = $('results-title');
const resultsBody = $('results-body');
if (config.sourceUrl) ($('source-link') as HTMLAnchorElement).href = config.sourceUrl;

let inflight: AbortController | null = null;

function setStatus(text: string, opts: { busy?: boolean; error?: boolean } = {}): void {
  clear(status);
  status.classList.toggle('error', opts.error === true);
  if (opts.busy) status.append(el('span', { class: 'spinner', 'aria-hidden': 'true' }));
  status.append(text);
}

function fieldError(input: HTMLInputElement, message: string | null): void {
  input.setAttribute('aria-invalid', message ? 'true' : 'false');
  if (input === domainInput) {
    domainError.hidden = !message;
    domainError.textContent = message ?? '';
  }
  if (message) input.focus();
}

async function onCopy(field: string, value: string, type: 'TXT' | 'MX' | 'CNAME'): Promise<void> {
  const ok = await copyText(value);
  setStatus(ok ? `Copied the ${field.toLowerCase()} to your clipboard.` : 'Could not copy automatically. Select the text and copy it yourself.', { error: !ok });
  if (ok && field === 'Value') track('record_copied', type);
}

function explainSection(domain: string, selector: string | undefined): HTMLElement | null {
  if (!config.turnstileSiteKey) return null;
  const out = el('div', { class: 'ai-result', 'aria-live': 'polite' });
  const box = el('div', { class: 'turnstile-box' });
  const btn = el('button', { type: 'button', class: 'secondary' }, 'Explain in more detail');
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    clear(out);
    out.append(el('p', {}, el('span', { class: 'spinner', 'aria-hidden': 'true' }), 'Writing a more detailed explanation…'));
    try {
      const token = await getTurnstileToken(box, config.turnstileSiteKey);
      const text = await fetchExplanation(domain, selector, token);
      clear(out);
      out.append(
        el('p', { class: 'ai-label' }, 'Written by AI from your public DNS records. It can make mistakes: the score and the records to copy above come from our checker, not the AI.'),
        el('div', { class: 'ai-output' }, text),
      );
      track('ai_explain_used');
    } catch (err) {
      clear(out);
      out.append(el('p', { class: 'field-error' }, err instanceof ApiError ? err.message : 'The detailed explanation is not available right now.'), el('p', {}, 'The explanations above cover everything you need.'));
      btn.disabled = false;
    }
  });
  return el(
    'section',
    { class: 'explain', 'aria-labelledby': 'explain-title' },
    el('h3', { id: 'explain-title' }, 'Want this in more detail?'),
    el('p', {}, 'An AI can walk you through these results in plain English. Only your public DNS records and our findings are sent.'),
    btn,
    box,
    out,
  );
}

function show(report: Report, selector: string | undefined): void {
  clear(resultsBody);
  resultsBody.append(renderReport(report, { onCopy: (f, v, t) => void onCopy(f, v, t) }, explainSection(report.domain, selector)));
  resultsTitle.textContent = `Results for ${report.domain}`;
  results.hidden = false;
  resultsTitle.focus();
  setStatus(`Done. ${report.domain} got grade ${report.grade}, ${report.score} out of 100.`);
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const d = validateDomain(domainInput.value);
  if (!d.ok) {
    fieldError(domainInput, d.reason);
    return;
  }
  fieldError(domainInput, null);
  let selector: string | undefined;
  if (selectorInput.value.trim() !== '') {
    const s = validateSelector(selectorInput.value);
    if (!s.ok) {
      selectorInput.setAttribute('aria-invalid', 'true');
      setStatus(s.reason, { error: true });
      selectorInput.focus();
      return;
    }
    selectorInput.setAttribute('aria-invalid', 'false');
    selector = s.selector;
  }

  inflight?.abort();
  const controller = new AbortController();
  inflight = controller;
  const timer = setTimeout(() => controller.abort(), 25_000);
  button.disabled = true;
  button.textContent = 'Checking…';
  results.setAttribute('aria-busy', 'true');
  setStatus(`Checking ${d.domain}…`, { busy: true });
  try {
    const report = await fetchReport(d.domain, selector, controller.signal);
    show(report, selector);
    track('check_run');
    track('grade_bucket', report.grade);
  } catch (err) {
    if (controller.signal.aborted && inflight !== controller) return; // superseded by a newer check
    const message = err instanceof ApiError ? err.message : controller.signal.aborted ? 'The check took too long. Please try again.' : 'Could not reach MailCheckr. Check your connection and try again.';
    setStatus(message, { error: true });
  } finally {
    clearTimeout(timer);
    if (inflight === controller) {
      inflight = null;
      button.disabled = false;
      button.textContent = 'Check my domain';
      results.removeAttribute('aria-busy');
    }
  }
});
