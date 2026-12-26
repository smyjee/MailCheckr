/**
 * Deterministic, templated explanations. Written for a small-business owner,
 * not a DNS engineer: say what we found, why it matters, and exactly what to
 * paste into the DNS dashboard. Works with no AI at all.
 */
import type { CheckResults } from './check';
import { policyRank, withDmarcTags } from './dmarc';
import { SPF_LOOKUP_LIMIT, parseSpf, withAll, withoutTerms } from './spf';
import type { Finding, RecordFix, Severity } from './types';

function rec(domain: string, host: string, type: RecordFix['type'], value: string, note?: string): RecordFix {
  const fqdn = host === '@' ? domain : `${host}.${domain}`;
  return { host, fqdn, type, value, ...(note ? { note } : {}) };
}

const ORDER: Record<Severity, number> = { bad: 0, warn: 1, info: 2, good: 3 };

function mxFindings(r: CheckResults): Finding[] {
  const out: Finding[] = [];
  const d = r.domain;
  if (r.mx.status === 'null') {
    out.push({ id: 'mx-null', area: 'mx', severity: 'good', title: 'Your domain says it receives no email (null MX).', detail: 'This tells other mail servers not to try delivering here, which is right for a domain that does not use email.' });
  } else if (r.mx.status === 'ok') {
    const who = r.mx.provider ? ` Your email looks like it is hosted by ${r.mx.provider.name}.` : '';
    out.push({ id: 'mx-ok', area: 'mx', severity: 'good', title: 'Your domain has mail servers set up.', detail: `Email to your domain has somewhere to go.${who}` });
  } else if (r.mx.status === 'invalid') {
    out.push({
      id: 'mx-invalid',
      area: 'mx',
      severity: 'bad',
      title: 'Your MX records are not valid.',
      detail: 'A "null MX" (0 .) must be the only MX record, and each MX needs a priority number and a server name. Mail servers may refuse or misroute your email.',
      fix: 'Remove the broken MX records. If you use email, keep only the records your email provider gives you. If you do not, keep only the null MX.',
    });
  } else if (r.mx.status === 'none') {
    out.push({
      id: 'mx-none',
      area: 'mx',
      severity: r.nonSending ? 'info' : 'warn',
      title: 'Your domain has no mail servers (MX records).',
      detail: r.nonSending
        ? 'That fits a domain that does not use email. A "null MX" record says so explicitly, so other servers stop trying.'
        : 'Nobody can email you at this domain, and you will not receive bounce messages or DMARC reports. If you do use email here, your email provider gives you the MX records to add.',
      ...(r.nonSending ? { fix: 'Add a null MX record.', record: rec(d, '@', 'MX', '0 .', 'Priority 0, server "." (a single dot).') } : {}),
    });
  } else {
    out.push({ id: 'mx-error', area: 'mx', severity: 'info', title: 'We could not read your MX records.', detail: 'The DNS lookup failed or timed out. Try again in a minute.' });
  }
  return out;
}

function spfFindings(r: CheckResults): Finding[] {
  const out: Finding[] = [];
  const s = r.spf;
  const d = r.domain;
  const provider = r.mx.provider;
  const suggested = r.nonSending ? 'v=spf1 -all' : provider ? `v=spf1 include:${provider.spfInclude} -all` : 'v=spf1 mx -all';
  const suggestedNote = r.nonSending
    ? undefined
    : provider
      ? `This authorizes ${provider.name}. Add an include: for every other service that sends email as you (newsletters, invoicing, your website), before -all.`
      : 'This authorizes your own mail servers. Add an include: for every service that sends email as you (your email provider, newsletters, invoicing), before -all. Your provider documents the include: to use.';

  if (s.status === 'temperror' && s.records.length === 0) {
    out.push({ id: 'spf-error', area: 'spf', severity: 'info', title: 'We could not read your SPF record.', detail: 'The DNS lookup failed or timed out. Try again in a minute.' });
    return out;
  }
  if (s.status === 'none') {
    out.push({
      id: 'spf-missing',
      area: 'spf',
      severity: 'bad',
      title: 'You have no SPF record.',
      detail: 'SPF is the list of servers allowed to send email as your domain. Without it, receivers cannot tell your real email from a forgery.',
      fix: 'Add this TXT record.',
      record: rec(d, '@', 'TXT', suggested, suggestedNote),
    });
    return out;
  }
  if (s.status === 'multiple') {
    const mechanisms = new Set<string>();
    for (const record of s.records) {
      for (const t of parseSpf(record).terms) if (!('kind' in t && t.kind === 'all') && !('name' in t && t.name === 'redirect')) mechanisms.add(t.raw);
    }
    const merged = ['v=spf1', ...mechanisms, '-all'].join(' ');
    out.push({
      id: 'spf-multiple',
      area: 'spf',
      severity: 'bad',
      title: `You have ${s.records.length} SPF records. You must have exactly one.`,
      detail: 'When there is more than one, receivers treat SPF as broken and ignore all of them.',
      fix: 'Delete all your SPF records (the TXT records starting with v=spf1) and replace them with one combined record. Check the combined list before saving: remove anything you no longer use, especially "+all".',
      record: rec(d, '@', 'TXT', merged, 'Replaces all existing v=spf1 records.'),
    });
  }

  const parsed = s.parsed;
  // One combined recommended record, so every SPF fix shows the same value:
  // drop ptr and includes that point nowhere, and end with -all.
  const fixable = parsed !== undefined && s.status !== 'multiple' && !parsed.redirect;
  const fixedValue = fixable
    ? withAll(parseSpf(withoutTerms(parsed, (t) => 'kind' in t && (t.kind === 'ptr' || (t.kind === 'include' && s.voidDomains.includes(t.value ?? ''))))), '-')
    : undefined;
  const fixedRecord = fixedValue && fixedValue !== parsed?.raw ? { record: rec(d, '@', 'TXT', fixedValue, 'Replaces your existing SPF record. It includes all the SPF fixes listed here.') } : {};
  if (s.effectiveAll === '+') {
    out.push({
      id: 'spf-plus-all',
      area: 'spf',
      severity: 'bad',
      title: 'Your SPF record lets any server in the world send email as you.',
      detail: '"+all" means "everyone is allowed". It defeats the purpose of SPF and lets anyone pass this check while pretending to be you.',
      fix: 'Change "+all" to "-all".',
      ...fixedRecord,
    });
  } else if (s.status !== 'multiple' && parsed) {
    if (s.effectiveAll === '-') {
      // Only praise it when the record actually works.
      if (s.status === 'ok') out.push({ id: 'spf-strict', area: 'spf', severity: 'good', title: 'Your SPF record is strict (-all).', detail: 'Servers not on your list are told to reject email claiming to be from you.' });
    } else if (s.effectiveAll === '~') {
      out.push({
        id: 'spf-softfail',
        area: 'spf',
        severity: 'info',
        title: 'Your SPF record ends in "~all" (soft fail).',
        detail: 'That is fine when DMARC is set to quarantine or reject, because DMARC makes the final call. Switching to "-all" is slightly stronger once you are sure every service that sends as you is listed.',
        ...(fixable ? { fix: 'Optional: switch to -all.', ...fixedRecord } : {}),
      });
    } else {
      out.push({
        id: 'spf-weak-all',
        area: 'spf',
        severity: 'bad',
        title: s.effectiveAll === '?' ? 'Your SPF record ends in "?all", which protects nothing.' : 'Your SPF record does not say what to do with other servers.',
        detail: 'Without "-all" or "~all" at the end, servers not on your list are treated as neutral, so forged email is not flagged.',
        fix: 'End the record with -all (or ~all while you test).',
        ...fixedRecord,
      });
    }
  }

  if (s.lookups > SPF_LOOKUP_LIMIT) {
    out.push({
      id: 'spf-too-many-lookups',
      area: 'spf',
      severity: 'bad',
      title: `Your SPF record needs ${s.lookups} DNS lookups. The limit is ${SPF_LOOKUP_LIMIT}.`,
      detail: 'Every include:, a, mx, ptr, exists and redirect costs a lookup, including the ones inside the services you include. Over 10, receivers treat SPF as broken.',
      fix: 'Remove services you no longer use. Replace a or mx with the ip4:/ip6: addresses they stand for. If you still need more, ask your providers whether they offer a narrower include, or move some senders to a subdomain with its own SPF record.',
    });
  }
  if (s.voidLookups > 0) {
    out.push({
      id: 'spf-void',
      area: 'spf',
      severity: s.voidLookups > 2 ? 'bad' : 'warn',
      title: `${s.voidLookups} of your SPF includes point to domains with no records.`,
      detail: `These do not exist or have no records: ${s.voidDomains.join(', ')}. They are usually left over from services you stopped using. More than 2 makes SPF fail.`,
      fix: 'Remove them.',
      ...fixedRecord,
    });
  }
  if (s.usesPtr && parsed) {
    out.push({
      id: 'spf-ptr',
      area: 'spf',
      severity: 'warn',
      title: 'Your SPF record uses "ptr", which is deprecated.',
      detail: 'It is slow and unreliable, and some receivers ignore it. It almost never does anything useful.',
      fix: 'Remove ptr.',
      ...fixedRecord,
    });
  }
  const syntax = parsed?.errors ?? [];
  const nested = s.errors.filter((e) => !syntax.includes(e) && !/lookups|do not exist|SPF records\./.test(e));
  if (syntax.length > 0) {
    out.push({ id: 'spf-syntax', area: 'spf', severity: 'bad', title: 'Your SPF record has a mistake in it.', detail: syntax.join(' '), fix: 'Fix or remove the parts listed. One typo can make receivers ignore the whole record.' });
  }
  if (nested.length > 0) {
    out.push({ id: 'spf-nested', area: 'spf', severity: 'warn', title: 'Something your SPF record includes has a problem.', detail: nested.join(' '), fix: 'Check that every include: is spelled right and still provided by that service.' });
  }
  if (s.usesMacros) {
    out.push({ id: 'spf-macros', area: 'spf', severity: 'info', title: 'Your SPF record uses macros.', detail: 'Parts of it depend on the server sending each message, so we could not check those parts.' });
  }
  if (s.truncated && s.lookups <= SPF_LOOKUP_LIMIT) {
    out.push({ id: 'spf-partial', area: 'spf', severity: 'info', title: 'We could not check every part of your SPF record.', detail: 'Some lookups failed or hit our safety limits. The lookup count may be higher than shown.' });
  }
  return out;
}

function dmarcFindings(r: CheckResults): Finding[] {
  const out: Finding[] = [];
  const dm = r.dmarc;
  const d = r.domain;
  const rua = `mailto:dmarc-reports@${d}`;
  const ruaNote = `Reports go to dmarc-reports@${d}. Create that mailbox, or use a free DMARC report service's address instead.`;

  if (dm.status === 'temperror') {
    out.push({ id: 'dmarc-error', area: 'dmarc', severity: 'info', title: 'We could not read your DMARC record.', detail: 'The DNS lookup failed or timed out. Try again in a minute.' });
    return out;
  }
  if (dm.status === 'none') {
    out.push(
      r.nonSending
        ? {
            id: 'dmarc-missing',
            area: 'dmarc',
            severity: 'bad',
            title: 'You have no DMARC record.',
            detail: 'DMARC tells receivers what to do with email that fails SPF and DKIM. Since this domain sends no email, you can go straight to rejecting everything that claims to be from it.',
            fix: 'Add this TXT record.',
            record: rec(d, '_dmarc', 'TXT', 'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s'),
          }
        : {
            id: 'dmarc-missing',
            area: 'dmarc',
            severity: 'bad',
            title: 'You have no DMARC record, so anyone can send email pretending to be you.',
            detail: 'DMARC tells receivers what to do with email that fails SPF and DKIM, and sends you reports about who is using your domain. Start in monitoring mode (p=none) so nothing you send is blocked while you check the reports.',
            fix: 'Add this TXT record now. After 2–4 weeks of clean reports, move to p=quarantine, then p=reject.',
            record: rec(d, '_dmarc', 'TXT', `v=DMARC1; p=none; rua=${rua}`, ruaNote),
          },
    );
    return out;
  }
  if (dm.status === 'multiple') {
    out.push({
      id: 'dmarc-multiple',
      area: 'dmarc',
      severity: 'bad',
      title: `You have ${dm.records.length} DMARC records. Receivers ignore all of them.`,
      detail: 'There must be exactly one TXT record starting with v=DMARC1 at _dmarc.',
      fix: 'Delete the extras and keep one.',
      record: rec(d, '_dmarc', 'TXT', withDmarcTags(dm.parsed, {}), 'Keep only this one.'),
    });
    return out;
  }
  const p = dm.parsed;
  if (!p) return out;
  if (p.errors.length > 0) {
    out.push({ id: 'dmarc-syntax', area: 'dmarc', severity: 'bad', title: 'Your DMARC record has mistakes in it.', detail: p.errors.join(' '), fix: 'Fix the parts listed. Receivers may ignore invalid tags or the whole record.' });
  }
  const withRua: Record<string, string> = p.rua.length === 0 ? { rua } : {};
  if (p.p === 'none') {
    out.push({
      id: 'dmarc-monitor-only',
      area: 'dmarc',
      severity: 'bad',
      title: 'Your DMARC policy is "none", so forged email is still delivered.',
      detail: 'p=none only monitors. It is the right first step, but it does not stop anyone. Rollout path: none → quarantine (sent to spam) → reject (blocked).',
      fix: p.rua.length > 0 ? 'Once your reports show your real email passes, move to quarantine.' : 'Turn on reports so you can see who sends as you, then move to quarantine once your real email passes.',
      record: rec(d, '_dmarc', 'TXT', withDmarcTags(p, { p: 'quarantine', ...withRua }), p.rua.length === 0 ? `Replaces your existing DMARC record. ${ruaNote}` : 'Replaces your existing DMARC record.'),
    });
  } else if (p.p === 'quarantine') {
    out.push({
      id: 'dmarc-quarantine',
      area: 'dmarc',
      severity: 'warn',
      title: `Your DMARC policy sends forged email to spam${p.pct < 100 ? `, but only ${p.pct}% of it` : ''}.`,
      detail: 'Quarantine is good. The last step is reject, which blocks forged email outright instead of putting it in spam.',
      fix: 'When your reports look clean, move to reject.',
      record: rec(d, '_dmarc', 'TXT', withDmarcTags(p, { p: 'reject', pct: null, ...withRua }), 'Replaces your existing DMARC record.'),
    });
  } else if (p.p === 'reject' && p.pct < 100) {
    out.push({
      id: 'dmarc-pct',
      area: 'dmarc',
      severity: 'warn',
      title: `Your DMARC policy only applies to ${p.pct}% of failing email.`,
      detail: 'The rest is treated as if your policy were one step weaker.',
      fix: 'Remove pct= (it defaults to 100%).',
      record: rec(d, '_dmarc', 'TXT', withDmarcTags(p, { pct: null }), 'Replaces your existing DMARC record.'),
    });
  } else if (p.p === 'reject') {
    out.push({ id: 'dmarc-reject', area: 'dmarc', severity: 'good', title: 'Your DMARC policy blocks forged email (p=reject).', detail: 'This is the strongest protection against people spoofing your domain.' });
  }
  if (p.rua.length === 0 && p.p !== 'none') {
    out.push({
      id: 'dmarc-no-rua',
      area: 'dmarc',
      severity: r.nonSending ? 'info' : 'warn',
      title: 'You are not receiving DMARC reports.',
      detail: 'Reports show who is sending email as your domain, including forgers and services you forgot to authorize.',
      fix: 'Add a rua= address.',
      record: rec(d, '_dmarc', 'TXT', withDmarcTags(p, { rua }), `Replaces your existing DMARC record. ${ruaNote}`),
    });
  }
  if (p.sp !== undefined && p.p !== undefined && policyRank(p.sp) < policyRank(p.p)) {
    out.push({
      id: 'dmarc-weak-sp',
      area: 'dmarc',
      severity: 'warn',
      title: `Your subdomains have a weaker policy (sp=${p.sp}).`,
      detail: `Forgers can send from made-up subdomains like billing.${d} and get the weaker treatment.`,
      fix: 'Remove sp= so subdomains get the same policy.',
      record: rec(d, '_dmarc', 'TXT', withDmarcTags(p, { sp: null }), 'Replaces your existing DMARC record.'),
    });
  }
  return out;
}

function dkimFindings(r: CheckResults): Finding[] {
  const out: Finding[] = [];
  const k = r.dkim;
  if (k.userSelector && !k.userSelectorFound) {
    out.push({ id: 'dkim-user-selector-missing', area: 'dkim', severity: 'warn', title: `No DKIM key at the selector "${k.userSelector}".`, detail: `We looked at ${k.userSelector}._domainkey.${r.domain} and found nothing. Check the spelling, or look in the email headers of a message you sent for "s=".` });
  }
  if (r.nonSending) {
    if (k.keys.length === 0) out.push({ id: 'dkim-not-needed', area: 'dkim', severity: 'good', title: 'DKIM is not needed for a domain that sends no email.', detail: 'Your SPF and DMARC records already tell receivers to reject anything claiming to be from it.' });
    return out;
  }
  const usable = k.keys.filter((x) => !x.revoked && x.errors.length === 0);
  if (usable.length === 0) {
    out.push({
      id: 'dkim-not-found',
      area: 'dkim',
      severity: 'warn',
      title: 'We did not find a DKIM key.',
      detail: `DKIM adds a tamper-proof signature to your email. We checked ${k.tried.length} common selector names, but DKIM keys can have any name, so "not found" may just mean you use one we did not guess.`,
      fix: r.mx.provider
        ? `${r.mx.provider.dkimHelp} If you think DKIM is already on, find "s=" in the DKIM-Signature header of an email you sent and enter it as the selector.`
        : 'Turn on DKIM signing in your email provider\'s admin settings and add the record they give you. If you think it is already on, find "s=" in the DKIM-Signature header of an email you sent and enter it as the selector.',
    });
  }
  for (const key of k.keys) {
    const where = `selector "${key.selector}"`;
    if (key.revoked) {
      out.push({ id: `dkim-revoked-${key.selector}`, area: 'dkim', severity: 'info', title: `The DKIM key at ${where} has been revoked.`, detail: 'Its public key is empty, which is how a retired key is switched off. That is fine if you no longer sign with it.' });
    } else if (key.errors.length > 0) {
      out.push({ id: `dkim-broken-${key.selector}`, area: 'dkim', severity: 'bad', title: `The DKIM key at ${where} is broken.`, detail: key.errors.join(' '), fix: 'Copy the record from your email provider again. Long keys are often cut off when pasted.' });
    } else if (key.strength === 'weak') {
      out.push({ id: `dkim-weak-${key.selector}`, area: 'dkim', severity: 'bad', title: `The DKIM key at ${where} is too short (${key.bits}-bit).`, detail: 'Keys under 1024 bits can be cracked, and many receivers ignore them.', fix: "Generate a new 2048-bit key in your email provider's settings and replace this record." });
    } else if (key.strength === 'ok') {
      out.push({ id: `dkim-1024-${key.selector}`, area: 'dkim', severity: 'warn', title: `The DKIM key at ${where} is 1024-bit. 2048-bit is recommended.`, detail: '1024-bit keys still work, but they are the minimum and are being phased out.', fix: "Rotate to a 2048-bit key in your email provider's settings." });
    } else {
      out.push({ id: `dkim-ok-${key.selector}`, area: 'dkim', severity: 'good', title: `DKIM is set up at ${where} (${key.keyType === 'ed25519' ? 'Ed25519' : `${key.bits}-bit RSA`}).`, detail: 'Your email carries a signature receivers can check.' });
    }
    if (key.testing && !key.revoked) {
      out.push({ id: `dkim-testing-${key.selector}`, area: 'dkim', severity: 'warn', title: `The DKIM key at ${where} is in test mode (t=y).`, detail: 'Receivers may treat its signatures as if they were not there.', fix: 'Remove t=y from the record once you have confirmed signing works.' });
    }
  }
  if (k.incomplete) out.push({ id: 'dkim-partial', area: 'dkim', severity: 'info', title: 'Some DKIM lookups failed.', detail: 'We may have missed a key. Try again in a minute.' });
  return out;
}

function extraFindings(r: CheckResults, now: Date): Finding[] {
  const out: Finding[] = [];
  const d = r.domain;
  const today = now.toISOString().slice(0, 10).replace(/-/g, '');
  if (!r.nonSending) {
    if (r.mtaSts.status === 'ok') {
      out.push({ id: 'mtasts-ok', area: 'mtasts', severity: 'good', title: 'MTA-STS is published.', detail: 'Other servers are told to always encrypt email sent to you. (We check only the DNS record, not the policy file on your website.)' });
    } else if (r.mx.status === 'ok') {
      out.push({
        id: 'mtasts-missing',
        area: 'mtasts',
        severity: 'info',
        title: 'Optional: MTA-STS is not set up.',
        detail: 'MTA-STS makes other servers always use encryption when sending email to you, so it cannot be read in transit. It needs this DNS record plus a small policy file on your website.',
        fix: `Publish a policy file at https://mta-sts.${d}/.well-known/mta-sts.txt (your email provider documents its contents), then add this record. Change the id whenever you change the policy.`,
        record: rec(d, '_mta-sts', 'TXT', `v=STSv1; id=${today}01`),
      });
    }
    if (r.tlsRpt.status === 'ok') {
      out.push({ id: 'tlsrpt-ok', area: 'tlsrpt', severity: 'good', title: 'TLS reporting is set up.', detail: 'You will hear about problems delivering encrypted email to you.' });
    } else if (r.mx.status === 'ok') {
      out.push({
        id: 'tlsrpt-missing',
        area: 'tlsrpt',
        severity: 'info',
        title: 'Optional: TLS reporting is not set up.',
        detail: 'TLS-RPT sends you daily reports about problems encrypting email sent to you. It is one record and pairs well with MTA-STS.',
        fix: 'Add this TXT record.',
        record: rec(d, '_smtp._tls', 'TXT', `v=TLSRPTv1; rua=mailto:tls-reports@${d}`, `Reports go to tls-reports@${d}. Create that mailbox or use another address.`),
      });
    }
    const enforced = r.dmarc.parsed?.p !== undefined && policyRank(r.dmarc.parsed.p) >= 1 && r.dmarc.status === 'ok';
    if (r.bimi.status === 'ok') {
      out.push({ id: 'bimi-ok', area: 'bimi', severity: 'good', title: 'BIMI is set up.', detail: enforced ? 'Supporting inboxes can show your logo next to your email.' : 'But BIMI only works once DMARC is set to quarantine or reject.' });
    } else if (enforced) {
      out.push({
        id: 'bimi-missing',
        area: 'bimi',
        severity: 'info',
        title: 'Optional: BIMI (your logo in the inbox) is not set up.',
        detail: 'With DMARC enforced you are eligible. Some inboxes show the logo from this record; Gmail and Apple Mail also require a paid Verified Mark Certificate.',
        fix: 'Host your logo as an SVG (the "SVG Tiny PS" format) on your website, then add this record with its address.',
        record: rec(d, 'default._bimi', 'TXT', `v=BIMI1; l=https://${d}/logo.svg`, 'Change the link to where your logo actually is.'),
      });
    }
  }
  if (r.dnssec.validated) out.push({ id: 'dnssec-ok', area: 'dnssec', severity: 'good', title: 'DNSSEC is on.', detail: 'Your DNS answers are signed, so they are hard to forge.' });
  else out.push({ id: 'dnssec-off', area: 'dnssec', severity: 'info', title: 'Optional: DNSSEC is not on.', detail: 'DNSSEC signs your DNS records so attackers cannot forge them. Most registrars and DNS hosts can turn it on with one click.', fix: 'Turn on DNSSEC in your DNS host\'s dashboard, and if your registrar is separate, add the DS record it gives you there.' });
  return out;
}

function lockdownFinding(r: CheckResults): Finding[] {
  // A domain that looks unused but is not locked down: offer the 3-record recipe.
  if (r.nonSending || r.mx.status !== 'none' || r.spf.status !== 'none') return [];
  return [
    {
      id: 'lockdown-hint',
      area: 'mx',
      severity: 'info',
      title: 'Does this domain send email? If not, lock it down with three records.',
      detail: `Unused domains are popular with spammers because nobody is watching them. If no one sends email from ${r.domain}, add: a null MX ("0 ."), SPF "v=spf1 -all", and DMARC "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s".`,
      fix: 'Add this SPF record, an MX record with priority 0 and server ".", and a TXT record at _dmarc with the DMARC value above.',
      record: rec(r.domain, '@', 'TXT', 'v=spf1 -all', 'Only if this domain sends no email at all.'),
    },
  ];
}

export function buildFindings(r: CheckResults, now: Date = new Date()): Finding[] {
  const all = [...lockdownFinding(r), ...dmarcFindings(r), ...spfFindings(r), ...dkimFindings(r), ...mxFindings(r), ...extraFindings(r, now)];
  const sorted = all.map((f, i) => ({ f, i })).sort((a, b) => ORDER[a.f.severity] - ORDER[b.f.severity] || a.i - b.i).map((x) => x.f);
  // Show each copy-paste record once: later findings point back to it.
  const seen = new Set<string>();
  return sorted.map((f) => {
    if (!f.record) return f;
    const key = `${f.record.host}|${f.record.type}|${f.record.value}`;
    if (!seen.has(key)) {
      seen.add(key);
      return f;
    }
    const rest: Finding = { ...f };
    delete rest.record;
    return { ...rest, fix: `${f.fix ? `${f.fix} ` : ''}The record to copy is in the ${f.area.toUpperCase()} finding above.` };
  });
}
