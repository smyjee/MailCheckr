/** MX parsing, null MX (RFC 7505) detection and mail-provider hints. */

export interface MxHost {
  preference: number;
  exchange: string;
}

export interface Provider {
  id: string;
  name: string;
  /** The SPF include the provider documents for sending mail. */
  spfInclude: string;
  /** Where to turn on DKIM signing, in plain English. */
  dkimHelp: string;
}

export interface MxEvaluation {
  status: 'ok' | 'null' | 'none' | 'invalid' | 'temperror';
  hosts: MxHost[];
  provider?: Provider;
}

const PROVIDERS: Array<{ match: RegExp; provider: Provider }> = [
  {
    match: /(^|\.)(aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)$/,
    provider: {
      id: 'google',
      name: 'Google Workspace',
      spfInclude: '_spf.google.com',
      dkimHelp: 'In the Google Admin console, go to Apps → Google Workspace → Gmail → Authenticate email, generate a 2048-bit key, add the TXT record it shows you, then click Start authentication.',
    },
  },
  {
    match: /\.mail\.protection\.outlook\.com$/,
    provider: {
      id: 'microsoft',
      name: 'Microsoft 365',
      spfInclude: 'spf.protection.outlook.com',
      dkimHelp: 'In the Microsoft Defender portal, go to Email & collaboration → Policies → Email authentication settings → DKIM, select your domain, add the two CNAME records it shows you (selector1 and selector2), then turn on signing.',
    },
  },
  {
    match: /(^|\.)mx\d*\.zoho(mail)?\.(com|eu|in|com\.au|jp)$/,
    provider: {
      id: 'zoho',
      name: 'Zoho Mail',
      spfInclude: 'zoho.com',
      dkimHelp: 'In the Zoho Mail admin console, go to Domains → your domain → Email configuration → DKIM, add a selector, publish the TXT record it shows you, then verify it.',
    },
  },
  {
    match: /\.messagingengine\.com$/,
    provider: {
      id: 'fastmail',
      name: 'Fastmail',
      spfInclude: 'spf.messagingengine.com',
      dkimHelp: 'In Fastmail settings, go to Domains, open your domain and add the three DKIM CNAME records (fm1, fm2, fm3) it lists.',
    },
  },
  {
    match: /(^|\.)mail(sec)?\.protonmail\.ch$/,
    provider: {
      id: 'proton',
      name: 'Proton Mail',
      spfInclude: '_spf.protonmail.ch',
      dkimHelp: 'In Proton Mail settings, go to Domain names, open your domain and add the three DKIM CNAME records it lists.',
    },
  },
  {
    match: /(^|\.)mx\d*\.mail\.icloud\.com$/,
    provider: {
      id: 'icloud',
      name: 'iCloud Mail',
      spfInclude: 'icloud.com',
      dkimHelp: 'iCloud shows a DKIM CNAME record (sig1) when you set up your custom domain. Add it at your DNS provider.',
    },
  },
];

export function parseMx(data: string): MxHost | null {
  const m = /^(\d{1,5})\s+(\S+)$/.exec(data.trim());
  if (!m) return null;
  const preference = Number(m[1]);
  if (preference > 65535) return null;
  const exchange = (m[2] as string).toLowerCase();
  return { preference, exchange: exchange === '.' ? '.' : exchange.replace(/\.$/, '') };
}

export function detectProvider(hosts: MxHost[]): Provider | undefined {
  for (const h of hosts) {
    const p = PROVIDERS.find((x) => x.match.test(h.exchange));
    if (p) return p.provider;
  }
  return undefined;
}

export function evaluateMx(records: string[], status: string): MxEvaluation {
  if (status === 'error' || status === 'servfail' || status === 'timeout' || status === 'budget') return { status: 'temperror', hosts: [] };
  const hosts = records.map(parseMx).filter((h): h is MxHost => h !== null).sort((a, b) => a.preference - b.preference);
  if (hosts.length === 0) return { status: records.length > 0 ? 'invalid' : 'none', hosts };
  const nulls = hosts.filter((h) => h.exchange === '.');
  if (nulls.length > 0) {
    // RFC 7505: a null MX must be the only MX record.
    return { status: hosts.length === 1 && nulls[0]?.preference === 0 ? 'null' : 'invalid', hosts };
  }
  return { status: 'ok', hosts, provider: detectProvider(hosts) };
}
