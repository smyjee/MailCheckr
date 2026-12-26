/** Shared types for checks, findings and scoring. Pure data, no DOM or network. */

export type RRType = 'A' | 'AAAA' | 'MX' | 'TXT' | 'CNAME';

export type DnsStatus =
  | 'ok' // NOERROR with at least one answer of the requested type
  | 'nodata' // NOERROR, no answer of the requested type
  | 'nxdomain'
  | 'servfail'
  | 'error' // anything else: bad response, network failure, refused name
  | 'timeout'
  | 'budget'; // per-request query budget exhausted

export interface DnsResult {
  name: string;
  type: RRType;
  status: DnsStatus;
  /** Record data. TXT strings are already unquoted and concatenated. */
  records: string[];
  /** DNSSEC "authenticated data" flag from the resolver. */
  ad: boolean;
}

export interface Resolver {
  query(name: string, type: RRType): Promise<DnsResult>;
  /** Number of upstream queries actually sent so far. */
  readonly used: number;
}

export type Area = 'mx' | 'spf' | 'dmarc' | 'dkim' | 'mtasts' | 'tlsrpt' | 'bimi' | 'dnssec';

export type Severity = 'good' | 'info' | 'warn' | 'bad';

/** A DNS record the user can copy into their DNS provider. */
export interface RecordFix {
  /** Host as most DNS dashboards want it: "@" for the domain itself, or a relative name like "_dmarc". */
  host: string;
  /** The full name, for dashboards that want it. */
  fqdn: string;
  type: 'TXT' | 'MX' | 'CNAME';
  value: string;
  /** Plain-English note shown under the record, e.g. "Replace the existing SPF record". */
  note?: string;
}

export interface Finding {
  id: string;
  area: Area;
  severity: Severity;
  /** One short sentence: what we found. */
  title: string;
  /** Why it matters, in plain English. */
  detail: string;
  /** What to do about it. */
  fix?: string;
  record?: RecordFix;
}
