/**
 * DKIM selectors we probe when the user does not give one. DKIM keys live at
 * <selector>._domainkey.<domain> and there is no way to list them, so this is
 * a best guess. The list is deliberately capped to keep each check cheap.
 */
export const COMMON_DKIM_SELECTORS: readonly string[] = [
  'google', // Google Workspace default
  'selector1', // Microsoft 365 (first of a rotating pair)
  'selector2', // Microsoft 365 (second of the pair)
  'k1', // Mailchimp / Mandrill, Klaviyo
  'k2', // Mailchimp / Mandrill rotation
  'k3', // Mailchimp rotation
  's1', // SendGrid (first of a pair), many others
  's2', // SendGrid (second of the pair)
  'default', // cPanel, many self-hosted servers, Rspamd defaults
  'dkim', // generic default used by many hosts
  'mail', // generic default used by many hosts
  'zoho', // Zoho Mail
  'zmail', // Zoho Mail (newer setups)
  'mandrill', // Mandrill transactional
  'smtp', // Mailgun and some hosts
  'mx', // Mailgun legacy setups
  'pm', // Postmark (older accounts)
  'sig1', // iCloud custom domains
  'protonmail', // Proton Mail (first of three)
  'fm1', // Fastmail (first of three)
  'mxvault', // MXroute and similar shared hosts
  'hs1', // HubSpot
  'amazonses', // Amazon SES legacy, non-Easy-DKIM setups
  'everlytickey1', // Everlytic (common in some regions)
];

export const MAX_DKIM_SELECTORS = 25;
