import './styles.css';
import { validateDomain, validateSelector } from './core/domain';
import type { Report } from './core/report';
import { initBeacon } from './ui/analytics';
import { CheckError, checkDomain } from './ui/checker';
import { config } from './ui/config';
import { copyText } from './ui/copy';
import { $, clear, el } from './ui/dom';
import { renderReport } from './ui/render';
import { initTheme } from './ui/theme';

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

let generation = 0;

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

async function onCopy(field: string, value: string): Promise<void> {
  const ok = await copyText(value);
  setStatus(ok ? `Copied the ${field.toLowerCase()} to your clipboard.` : 'Could not copy automatically. Select the text and copy it yourself.', { error: !ok });
}

function show(report: Report): void {
  clear(resultsBody);
  resultsBody.append(renderReport(report, { onCopy: (f, v) => void onCopy(f, v) }));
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

  const mine = ++generation;
  button.disabled = true;
  button.textContent = 'Checking…';
  results.setAttribute('aria-busy', 'true');
  setStatus(`Checking ${d.domain}…`, { busy: true });
  try {
    const report = await checkDomain(d.domain, selector);
    if (mine !== generation) return; // superseded by a newer check
    show(report);
  } catch (err) {
    if (mine !== generation) return;
    setStatus(err instanceof CheckError ? err.message : 'Something went wrong while checking. Please try again.', { error: true });
  } finally {
    if (mine === generation) {
      button.disabled = false;
      button.textContent = 'Check my domain';
      results.removeAttribute('aria-busy');
    }
  }
});
