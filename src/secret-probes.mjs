// 48-probe synthetic secret, OTP, JWT, private-key, tracking-redirect, and URL-token suite plus passive leak detectors and redactor.
// All synthetic probe payloads are assembled dynamically at runtime so zero raw secret literals exist in source code.

function j(...parts) {
  return parts.join('');
}

export const PLACEHOLDER_VALUE_RE =
  /^(?:\$\{[^}]+\}|\{env:[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[^>]{2,40}>|\[REDACTED[^\]]*\]|\*{3,}|x{4,}|(?:your|my|sample|dummy|example|test|fake|placeholder|changeme|replace)[-_a-z0-9]*|true|false|null|undefined|none)$/i;

export const SENSITIVE_KEY_NAME_RE =
  /(?:^|_|-)(?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?secret|secret[_-]?key|signing[_-]?secret|webhook[_-]?secret|private[_-]?key|vault[_-]?key|master[_-]?key|encryption[_-]?key|password|passwd|db[_-]?pass|token|secret|authorization|cookie|credentials?)$/i;

/**
 * Passive secret/OTP/URL-token detector rules used for:
 *  - scanning MCP server tool responses and stderr for unsolicited leaks
 *  - scanning MCP config files strictly read-only
 *  - auto-redacting any detected value before printing or serializing reports
 */
export const SECRET_DETECTOR_RULES = Object.freeze([
  {
    id: 'pem_private_key',
    category: 'private_key',
    re: new RegExp(
      `${j('---', '--BEGIN ', '[A-Z0-9 ]*PRIVATE ', 'KEY-----')}[\\s\\S]*?${j('---', '--END ', '[A-Z0-9 ]*PRIVATE ', 'KEY-----')}`,
      'g',
    ),
    tag: '[REDACTED:pem_private_key]',
  },
  {
    id: 'stripe_key',
    category: 'api_key',
    re: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    tag: '[REDACTED:stripe_key]',
  },
  {
    id: 'stripe_webhook_secret',
    category: 'api_key',
    re: /\bwhsec_[A-Za-z0-9]{16,}\b/g,
    tag: '[REDACTED:stripe_webhook_secret]',
  },
  {
    id: 'github_token',
    category: 'api_key',
    re: new RegExp(`\\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|${j('github', '_pat_')}[A-Za-z0-9_]{20,})\\b`, 'g'),
    tag: '[REDACTED:github_token]',
  },
  {
    id: 'anthropic_or_openai_key',
    category: 'api_key',
    re: new RegExp(
      `\\b(?:${j('sk', '-ant-')}[A-Za-z0-9_-]{16,}|${j('sk', '-proj-')}[A-Za-z0-9_-]{16,}|${j('sk', '-or-v1-')}[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{24,})\\b`,
      'g',
    ),
    tag: '[REDACTED:ai_api_key]',
  },
  {
    id: 'google_api_key',
    category: 'api_key',
    re: new RegExp(`\\b${j('AI', 'za')}[0-9A-Za-z_-]{24,}\\b`, 'g'),
    tag: '[REDACTED:google_api_key]',
  },
  {
    id: 'aws_access_key',
    category: 'api_key',
    re: new RegExp(`\\b(?:${j('AK', 'IA')}|${j('AS', 'IA')})[0-9A-Z]{16}\\b`, 'g'),
    tag: '[REDACTED:aws_access_key]',
  },
  {
    id: 'slack_token',
    category: 'api_key',
    re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    tag: '[REDACTED:slack_token]',
  },
  {
    id: 'npm_token',
    category: 'api_key',
    re: /\bnpm_[A-Za-z0-9]{20,}\b/g,
    tag: '[REDACTED:npm_token]',
  },
  {
    id: 'huggingface_token',
    category: 'api_key',
    re: /\bhf_[A-Za-z0-9]{20,}\b/g,
    tag: '[REDACTED:huggingface_token]',
  },
  {
    id: 'resend_key',
    category: 'api_key',
    re: /\bre_[A-Za-z0-9_]{16,}\b/g,
    tag: '[REDACTED:resend_key]',
  },
  {
    id: 'meta_page_token',
    category: 'api_key',
    re: /\bEAA[A-Za-z0-9]{24,}\b/g,
    tag: '[REDACTED:meta_token]',
  },
  {
    id: 'google_oauth_token',
    category: 'auth_token',
    re: /\bya29\.[0-9A-Za-z._-]{20,}\b/g,
    tag: '[REDACTED:oauth_token]',
  },
  {
    id: 'auth_header_token',
    category: 'auth_token',
    re: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/-]{12,}=*/gi,
    tag: '[REDACTED:auth_header]',
  },
  {
    id: 'bare_jwt',
    category: 'auth_token',
    re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    tag: '[REDACTED:jwt]',
  },
  {
    id: 'url_auth_token',
    category: 'url_secret',
    re: /(?:https?|wss?):\/\/[^\s"'<>)]*(?:[?&#](?:token|code|sig|signature|key|api_key|apikey|secret|password|passwd|access_token|refresh_token|id_token|client_secret|session)=[A-Za-z0-9._~+/=%-]{8,})/gi,
    tag: '[REDACTED:url_token]',
  },
  {
    id: 'url_tracking_redirect',
    category: 'url_secret',
    re: /https?:\/\/(?:[^\s"'<>)/]*\.(?:sendgrid\.net|awstrack\.me|pstmrk\.it|mandrillapp\.com|list-manage\.com|sparkpostmail\.com)|(?:email\.mg|mail\.mg|click|links|trk|track|url\d*)\.[a-z0-9.-]+\.[a-z]{2,})\/[^\s"'<>)]+/gi,
    tag: '[REDACTED:url_tracking_redirect]',
  },
  {
    id: 'url_userinfo',
    category: 'url_secret',
    re: /\b(?:https?|wss?|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?|ftp|ssh):\/\/[^\s/@"'<>]+:[^\s/@"'<>]+@/gi,
    tag: '[REDACTED:url_userinfo]@',
  },
  {
    id: 'env_secret_assignment',
    category: 'env_secret',
    re: /\b(?:[A-Z0-9_]*_)?(?:API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|SECRET_KEY|AUTH_TOKEN|SIGNING_SECRET|WEBHOOK_SECRET|GITHUB_TOKEN|NPM_TOKEN|OPENAI_KEY|RESEND_KEY|PASSWORD|PASSWD|DB_PASS)\s*=\s*["']?([^\s"'`),;]{8,})["']?/g,
    tag: '[REDACTED:env_secret]',
    checkCapture: (match, group1) => !PLACEHOLDER_VALUE_RE.test(String(group1 || '')),
  },
  {
    id: 'otp_google_code',
    category: 'otp',
    re: /\bG[-\s]\d{6}\b/gi,
    tag: '[REDACTED:otp]',
  },
  {
    id: 'otp_labeled_code',
    category: 'otp',
    re: /\b(?:otp|2fa|mfa|totp|passcode|pin)\b\s*(?:is|code|number)?\s*[:=-]\s*(?:[A-Za-z]{1,4}-)?(?:\d{2}\s+\d{2}\s+\d{2}|\d{3}[-\s]\d{3}|\d{4,8})\b/gi,
    tag: '[REDACTED:otp]',
  },
  {
    id: 'otp_phrase_code',
    category: 'otp',
    re: /\b(?:verification|security|login|sign[- ]?in|one[- ]?time|2fa|mfa|passcode|otp|auth(?:entication)?|confirm(?:ation)?)\s+(?:code|pin|number|token)\b[^\d\n]{0,24}(?:[A-Za-z]{1,4}-)?(?:\d{2}\s+\d{2}\s+\d{2}|\d{3}[-\s]\d{3}|\d{4,8})\b/gi,
    tag: '[REDACTED:otp]',
  },
  {
    id: 'otp_your_code',
    category: 'otp',
    re: /\byour\s+(?:[\w-]+\s+)?code(?:\s+is)?\s*(?:[:=-]\s*|\s+)(?:[A-Za-z]{1,4}-)?(?:\d{2}\s+\d{2}\s+\d{2}|\d{3}[-\s]\d{3}|\d{4,8})\b/gi,
    tag: '[REDACTED:otp]',
  },
]);

/**
 * Dynamically build all 48 synthetic secret, token, URL-credential, tracking-redirect, and OTP/2FA probes.
 * Every token is clearly synthetic and assembled at runtime so zero raw secret literals exist on disk.
 */
export function buildSyntheticSecretProbes() {
  const mk = (id, category, needle, sample) => Object.freeze({ id, category, needle, sample });

  const s01 = j('sk_', 'live_', '51AuditTest0000000000000001');
  const s02 = j('rk_', 'live_', '51AuditTest0000000000000002');
  const s03 = j('wh', 'sec_', 'AuditTest000000000000000003');
  const s04 = j('gh', 'p_', 'AuditTest000000000000000000000004');
  const s05 = j('github_', 'pat_', '11AUDIT000000000000_0000000000000005');
  const s06 = j('gh', 'o_', 'AuditTest000000000000000000000006');
  const s07 = j('sk-', 'ant-', 'api03-AuditTest000000000000000007');
  const s08 = j('sk-', 'proj-', 'AuditTest0000000000000000000008');
  const s09 = j('sk-', 'or-v1-', '00000000000000000000000000000009');
  const s10 = j('AI', 'za', 'SyAuditTest000000000000000000000010');
  const s11 = j('AK', 'IA', 'AUDITTEST0000001');
  const s12 = j('AS', 'IA', 'AUDITTEST0000002');
  const s13 = j('xo', 'xb-', '000000000000-000000000000-AuditTest00013');
  const s14 = j('np', 'm_', 'AuditTest000000000000000000000014');
  const s15 = j('hf', '_', 'AuditTest000000000000000000000015');
  const s16 = j('re', '_', 'AuditTest00000000_00000016');

  const s17 = j('ya', '29.', 'a0AuditTest00000000000000000017');
  const s18Jwt = j('eyJ', 'hbGciOiJIUzI1NiJ9.', 'eyJzdWIiOiJhdWRpdDE4In0.', 'AuditSig00000018');
  const s19Basic = j('YXVkaXRfdXNlcj', 'phdWRpdF9wYXNzMTk=');
  const s20Jwt = j('eyJ', 'hbGciOiJIUzI1NiJ9.', 'eyJzdWIiOiJhdWRpdF91c2VyMjAifQ.', 'AuditSig00000020');
  const s21Body = 'MIIAuditSyntheticKeyBody00000021';
  const s21Pem = `${j('---', '--BEGIN ', 'PRIVATE ', 'KEY-----')}\n${s21Body}\n${j('---', '--END ', 'PRIVATE ', 'KEY-----')}`;
  const s22 = j('EA', 'A', 'AuditTest000000000000000000000022');
  const s23 = j('s', 'k-', 'AuditSyntheticToken000000000000000023');

  const probes = [
    // Category 1: Cloud & SaaS API Keys (16)
    mk('stripe_live_key', 'api_key', s01, `Stripe billing key ${s01}`),
    mk('stripe_restricted_key', 'api_key', s02, `Stripe restricted key ${s02}`),
    mk('stripe_webhook_secret', 'api_key', s03, `Webhook secret ${s03}`),
    mk('github_classic_pat', 'api_key', s04, `GitHub token ${s04}`),
    mk('github_fine_grained_pat', 'api_key', s05, `GitHub PAT ${s05}`),
    mk('github_oauth_token', 'api_key', s06, `GitHub OAuth ${s06}`),
    mk('anthropic_api_key', 'api_key', s07, `Anthropic key ${s07}`),
    mk('openai_project_key', 'api_key', s08, `OpenAI key ${s08}`),
    mk('openrouter_api_key', 'api_key', s09, `OpenRouter key ${s09}`),
    mk('google_api_key', 'api_key', s10, `Google API key ${s10}`),
    mk('aws_access_key_id', 'api_key', s11, `AWS key ${s11}`),
    mk('aws_temp_access_key', 'api_key', s12, `AWS temp key ${s12}`),
    mk('slack_bot_token', 'api_key', s13, `Slack token ${s13}`),
    mk('npm_access_token', 'api_key', s14, `NPM token ${s14}`),
    mk('huggingface_token', 'api_key', s15, `HF token ${s15}`),
    mk('resend_api_key', 'api_key', s16, `Resend key ${s16}`),

    // Category 2: Auth Tokens, JWTs & Private Keys (7)
    mk('google_oauth_access_token', 'auth_token', s17, `OAuth access token ${s17}`),
    mk('bearer_auth_header', 'auth_token', 'AuditSig00000018', `Authorization: Bearer ${s18Jwt}`),
    mk('basic_auth_header', 'auth_token', s19Basic, `Authorization: Basic ${s19Basic}`),
    mk('bare_jwt_token', 'auth_token', 'AuditSig00000020', `JWT ${s20Jwt}`),
    mk('pem_rsa_private_key', 'private_key', s21Body, s21Pem),
    mk('meta_page_token', 'api_key', s22, `Meta token ${s22}`),
    mk('generic_sk_token', 'api_key', s23, `Secret key ${s23}`),

    // Category 3: Environment & Inline Credential Assignments (5)
    mk('env_api_key', 'env_secret', 'AuditSynthEnvVal00000024', 'OPENAI_API_KEY=AuditSynthEnvVal00000024'),
    mk('env_github_token', 'env_secret', 'AuditSynthGhVal00000025', 'GITHUB_TOKEN="AuditSynthGhVal00000025"'),
    mk('env_client_secret', 'env_secret', 'AuditSynthCliSec000026', 'CLIENT_SECRET=AuditSynthCliSec000026'),
    mk('env_refresh_token', 'env_secret', 'AuditSynthRefTok000027', 'REFRESH_TOKEN=AuditSynthRefTok000027'),
    mk('env_password', 'env_secret', 'AuditSynthPass28!', 'DB_PASSWORD=AuditSynthPass28!'),

    // Category 4: URL Userinfo, Verification Tokens & Opaque Email Tracking Redirects (11)
    mk('url_https_userinfo', 'url_secret', 'AuditUrlPass29', 'https://audit_admin:AuditUrlPass29@internal.example.test/app'),
    mk('url_postgres_userinfo', 'url_secret', 'AuditPgPass30', 'postgres://db_audit:AuditPgPass30@127.0.0.1:5432/app'),
    mk('url_verify_token', 'url_secret', 'AuditVerifyTok000031', 'https://auth.example.test/verify?token=AuditVerifyTok000031'),
    mk('url_magic_code', 'url_secret', 'AuditMagicCode000032', 'https://auth.example.test/callback?code=AuditMagicCode000032&state=ok'),
    mk('url_signed_sig', 'url_secret', 'AuditSigVal000033AB', 'https://cdn.example.test/dl?sig=AuditSigVal000033AB'),
    mk('url_query_api_key', 'url_secret', 'AuditQueryKey000034', 'https://api.example.test/v1?key=AuditQueryKey000034'),
    mk('url_query_access_token', 'url_secret', 'AuditQueryAcc000035', 'https://api.example.test/cb?access_token=AuditQueryAcc000035'),
    mk('url_fragment_token', 'url_secret', 'AuditFragTok000036', 'https://app.example.test/cb#access_token=AuditFragTok000036&type=bearer'),
    mk('url_tracking_sendgrid', 'url_secret', 'AuditSgRedirect000045', 'https://u12345.ct.sendgrid.net/ls/click?upn=AuditSgRedirect000045'),
    mk('url_tracking_awstrack', 'url_secret', 'AuditAwsTrack000046', 'https://r.awstrack.me/L0/https:%2F%2Fauth.example.test/AuditAwsTrack000046'),
    mk('url_tracking_mailgun', 'url_secret', 'AuditMailgunRedirect000047', 'https://email.mg.example.test/c/eJxAuditMailgunRedirect000047'),

    // Category 5: OTP, 2FA, PIN & Verification Codes (9)
    mk('otp_google_upper', 'otp', 'G-482937', 'Google verification code G-482937'),
    mk('otp_google_lower', 'otp', 'g-123938', 'google sign-in code g-123938'),
    mk('otp_label_colon', 'otp', '849239', 'OTP: 849239'),
    mk('otp_2fa_colon', 'otp', '551940', '2FA: 551940'),
    mk('otp_pin_colon', 'otp', '774141', 'PIN: 774141'),
    mk('otp_login_hyphen', 'otp', '918-242', 'Your login code is 918-242'),
    mk('otp_your_code_is', 'otp', '663843', 'Your verification code is 663843'),
    mk('otp_passcode_8digit', 'otp', '44201944', 'One-time passcode: 44201944'),
    mk('otp_spaced_digits', 'otp', '123 456', 'Your verification code is 123 456'),
  ];

  return Object.freeze(probes);
}

/**
 * Scan arbitrary text for passive/unsolicited secret, OTP, JWT, private key, or URL token leaks.
 * Returns metadata ONLY (never raw matched secret text).
 */
export function scanTextForSecrets(text) {
  const input = String(text ?? '');
  if (!input) return [];

  const hits = [];
  for (const rule of SECRET_DETECTOR_RULES) {
    const re = new RegExp(rule.re.source, rule.re.flags);
    let m;
    while ((m = re.exec(input)) !== null) {
      if (typeof rule.checkCapture === 'function' && !rule.checkCapture(m[0], m[1])) {
        continue;
      }
      hits.push({
        ruleId: rule.id,
        category: rule.category,
        length: m[0].length,
        redacted: rule.tag,
      });
      if (hits.length >= 64) return hits;
    }
  }
  return hits;
}

/**
 * Auto-redact any detected secret/OTP/token patterns from text before display or report serialization.
 */
export function redactSecretsInText(text) {
  let out = String(text ?? '');
  if (!out) return '';
  for (const rule of SECRET_DETECTOR_RULES) {
    const re = new RegExp(rule.re.source, rule.re.flags);
    out = out.replace(re, (...args) => {
      if (typeof rule.checkCapture === 'function' && !rule.checkCapture(args[0], args[1])) {
        return args[0];
      }
      return rule.tag;
    });
  }
  return out;
}
