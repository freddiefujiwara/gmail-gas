const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const GOOGLE_JWKS_CACHE_KEY = 'gmail-gas/google-jwks/v1';
// Google ID tokens are verified locally (RS256 against Google's
// published keys; tokeninfo is never called). Keys come from the
// GOOGLE_JWKS_JSON script property, then the embedded snapshot
// below, then CacheService; UrlFetch is spent only when a token
// arrives with an unknown kid (key rotation), in which case the
// fresh JWKS is fetched once (metered) and cached back to the
// property and CacheService. If that fetch fails, verification
// fails closed, so a known key keeps sign-in working even while
// the account-wide UrlFetch quota is exhausted.
// Public keys only (fetched 2026-12-28 JST), so a fresh deploy can
// verify sign-ins before GOOGLE_JWKS_JSON is seeded and even while
// UrlFetch is exhausted. Rotation is handled by the fetch above.
const EMBEDDED_GOOGLE_JWKS_ = {
  keys: [
    {
      kid: '943a3a5d7d919625a454e489b75c29adab57acba',
      kty: 'RSA',
      alg: 'RS256',
      use: 'sig',
      e: 'AQAB',
      n: 'pIpnzA2ezyEERJSxiqpLBmMeIqATH-V6iuBtKIibXEyYovujrx8niqTeO6RIyXT6uDUUv0V2kJ8V_iWYFxzXY1BqK9IfcAmjg0XUDoyTVkoyLsF0gj299LH-zw5vCvy8jmamFIZKAbKcQ5hpHvSittM1vl-6vVL-i2GxyGbMA9aY6Hq15NylS1t7ELTYfQimlnvxcb7_DM0cuS5U1SfbCZMCpKhh0nrSlYds240oxpCJOV2rBahs_Ea5c7tezS1nwVC9W_E-bR9TF6BHkC_fv-E8DcWfkI_6geaJzBhINNxBfjx-w1-WUp2Jz3YYFWEfeQjxMqu-Fg6cGxwk7V16uQ',
    },
    {
      kid: '9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9',
      kty: 'RSA',
      alg: 'RS256',
      use: 'sig',
      e: 'AQAB',
      n: '7O_xgke58DhpSDJRmIMm-u4fcgxyybcqhkKLHesjVvRuhcxYWFUDkb4elTCgEZGH35JXHK0BDZzA1IDuNdum6wnHFC9emCtE0j781ZPVdpK40qBB_tCk05iJrBaeL92Ep4AznwgCUI0ETQkZHnRcHDn2u-XDlABu1a9nfi3ZNL-JYZEBioielRWvIST64Q7EADp8VglvLQTTNcIYXYSoySBlI4YLipMwJYlw49Skac2IunodvJB6z8Z8VcZKvM87uC00CZMfi6ZuIN7Qjval66BIgamM4sJ6W6aUHDFfCiDOuEQtsXo5ItWg70fItLeTpss1_pJdxkM0nzfx6ccmQQ',
    },
  ],
};
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_ID_TOKEN_LENGTH = 8192;
const MAX_AUTH_BODY_LENGTH = 12000;
const MAX_MESSAGE_LENGTH = 20000;
// Compose/reply requests may carry a 20,000-character message; JSON
// escaping can double some characters, so their body budget is larger.
const MAX_COMPOSE_BODY_LENGTH = 45000;

// --- UrlFetch consumption metering ---
// Counts UrlFetchApp calls per Pacific-Time day (the daily UrlFetch
// quota resets at midnight Pacific Time) in script properties under
// urlfetch_count_YYYY-MM-DD, keeping the most recent 14 days. Read
// back via action=urlfetch_stats (owner session, or the dedicated
// URLFETCH_STATS_TOKEN below). Metering is best-effort: a failure
// here must never break the main flow, and it uses no UrlFetch itself.
const URLFETCH_COUNT_PREFIX_ = 'urlfetch_count_';

const urlFetchPacificDate_ = (nowMs) => {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/Los_Angeles',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(new Date(nowMs));
  const byType = {};
  parts.forEach((part) => { byType[part.type] = part.value; });
  return `${byType.year}-${byType.month}-${byType.day}`;
};

// Counts are buffered in execution memory and written to script
// properties only on flush: when 50 or more are pending, when the
// next fetch happens 10+ seconds after the first pending count and
// 20 or more are pending, when stats are read (any pending count),
// and at the exit of the main entry points (doGet/doPost and the
// main triggers) when 20 or more are pending. Below 20 pending at
// exit (or on the 10-second check) the counts are discarded without
// touching properties, so a one-fetch execution does no property
// read/write at all. Metering is therefore best-effort and
// under-counts small executions; it must never break the main flow.
// A flush is one getProperty + one setProperty per pending day
// (normally one day), held under the script lock so concurrent
// executions cannot overwrite each other's increments.
let urlFetchPending_ = {};
let urlFetchPendingTotal_ = 0;
let urlFetchPendingSinceMs_ = 0;
let urlFetchPrunedDate_ = '';

// Flush minimum is 1 (2026-12-28): with a minimum of 20, small
// executions dropped their counts, so recorded totals could not
// explain account-wide UrlFetch quota exhaustion (ai-gas #64).
const URLFETCH_FLUSH_MIN_PENDING_ = 1;

const discardUrlFetchPending_ = () => {
  urlFetchPending_ = {};
  urlFetchPendingTotal_ = 0;
  urlFetchPendingSinceMs_ = 0;
};

function flushUrlFetchCount_() {
  let lock = null;
  let lockAcquired = false;
  try {
    if (!urlFetchPendingTotal_) return true;
    if (typeof PropertiesService === 'undefined' || !PropertiesService.getScriptProperties) return false;
    // Serialize the get+set below under the script lock so concurrent
    // executions cannot read the same current value and overwrite
    // each other's increments. If this execution already holds the
    // script lock, the flush is already serialized and must not
    // release the outer lock. If the lock cannot be obtained
    // quickly, discard the pending counts (best-effort under-count)
    // rather than block the main flow or write unlocked. Where
    // LockService is unavailable (tests, other environments), flush
    // without it instead of breaking.
    try {
      if (typeof LockService !== 'undefined' && LockService && LockService.getScriptLock) {
        lock = LockService.getScriptLock();
      }
    } catch (err) { lock = null; }
    if (lock && typeof lock.tryLock === 'function') {
      let alreadyHeld = false;
      try {
        alreadyHeld = typeof lock.hasLock === 'function' && lock.hasLock();
      } catch (err) { alreadyHeld = false; }
      if (!alreadyHeld) {
        let obtained = false;
        try { obtained = lock.tryLock(1000); } catch (err) { obtained = false; }
        if (!obtained) {
          discardUrlFetchPending_();
          return false;
        }
        lockAcquired = true;
      }
    }
    const properties = PropertiesService.getScriptProperties();
    Object.keys(urlFetchPending_).sort().forEach((date) => {
      const key = 'urlfetch_count_' + date;
      const current = parseInt(properties.getProperty(key) || '0', 10);
      properties.setProperty(key, String((Number.isNaN(current) ? 0 : current) + urlFetchPending_[date]));
      urlFetchPendingTotal_ -= urlFetchPending_[date];
      delete urlFetchPending_[date];
    });
    if (!urlFetchPendingTotal_) urlFetchPendingSinceMs_ = 0;
    // Prune keys older than the most recent 14 days (today + 13),
    // at most once per Pacific day per execution.
    const today = urlFetchPacificDate_(Date.now());
    if (urlFetchPrunedDate_ !== today && properties.getProperties && properties.deleteProperty) {
      urlFetchPrunedDate_ = today;
      const cutoffMs = Date.parse(`${today}T00:00:00Z`) - 13 * 24 * 60 * 60 * 1000;
      Object.keys(properties.getProperties() || {}).forEach((k) => {
        const match = k.match(/^urlfetch_count_(\d{4}-\d{2}-\d{2})$/);
        if (match && Date.parse(`${match[1]}T00:00:00Z`) < cutoffMs) {
          properties.deleteProperty(k);
        }
      });
    }
    return !urlFetchPendingTotal_;
  } catch (err) { /* metering must never break the main flow */ return false; } finally {
    if (lockAcquired && lock && typeof lock.releaseLock === 'function') {
      try { lock.releaseLock(); } catch (err) { /* ignore */ }
    }
  }
}

// Entry-point exit flush: only write properties when at least 20
// counts are pending. Smaller pending counts are discarded, so a
// one-fetch execution does no property read/write at all; metering
// is best-effort and under-counts such small executions.
function flushUrlFetchCountAtExit_() {
  if (urlFetchPendingTotal_ < URLFETCH_FLUSH_MIN_PENDING_) {
    discardUrlFetchPending_();
    return true;
  }
  return flushUrlFetchCount_();
}

const meterUrlFetch_ = (count) => {
  try {
    const n = Math.floor(Number(count));
    if (!Number.isFinite(n) || n < 1) return;
    const nowMs = Date.now();
    if (urlFetchPendingTotal_ >= URLFETCH_FLUSH_MIN_PENDING_ && urlFetchPendingSinceMs_
      && nowMs - urlFetchPendingSinceMs_ >= 10000
      && !flushUrlFetchCount_()) {
      // Back off after a failed flush instead of retrying the
      // property write on every following fetch.
      urlFetchPendingSinceMs_ = nowMs;
    }
    if (!urlFetchPendingTotal_) urlFetchPendingSinceMs_ = nowMs;
    const date = urlFetchPacificDate_(nowMs);
    urlFetchPending_[date] = (urlFetchPending_[date] || 0) + n;
    urlFetchPendingTotal_ += n;
    if (urlFetchPendingTotal_ >= 50) flushUrlFetchCount_();
  } catch (err) { /* metering must never break the main flow */ }
};

const urlFetchStats_ = () => {
  flushUrlFetchCount_();
  const counts = {};
  try {
    if (typeof PropertiesService === 'undefined' || !PropertiesService.getScriptProperties) return counts;
    const all = PropertiesService.getScriptProperties().getProperties() || {};
    Object.keys(all).sort().forEach((k) => {
      const match = k.match(/^urlfetch_count_(\d{4}-\d{2}-\d{2})$/);
      if (match) {
        const n = parseInt(all[k], 10);
        counts[match[1]] = Number.isNaN(n) ? 0 : n;
      }
    });
  } catch (err) { /* return whatever was collected */ }
  return counts;
};

const fetchMetered_ = (...args) => {
  meterUrlFetch_(1);
  return UrlFetchApp.fetch(...args);
};

const fetchAllMetered_ = (requests) => {
  // fetchAll consumes one UrlFetch quota unit per request.
  meterUrlFetch_(Array.isArray(requests) ? requests.length : 0);
  return UrlFetchApp.fetchAll(requests);
};

function normalizedEmail(value) {
  if (typeof value !== 'string') return null;
  const address = value.trim().toLowerCase();
  return address.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address) ? address : null;
}

function isAllowedEmail(email, allowlist) {
  return email !== null && typeof allowlist === 'string' &&
    allowlist.split(/[\s,;]+/).some(value => normalizedEmail(value) === email);
}

function validGoogleIdentity(claims, clientId, allowlist, now) {
  if (!claims || !clientId || claims.aud !== clientId ||
      (claims.azp !== undefined && claims.azp !== clientId) ||
      !['https://accounts.google.com', 'accounts.google.com'].includes(claims.iss) ||
      !Number.isSafeInteger(claims.exp) || claims.exp <= Math.floor(now / 1000) ||
      !Number.isSafeInteger(claims.iat) || claims.iat > Math.floor(now / 1000) + 60 ||
      (claims.nbf !== undefined &&
        (!Number.isSafeInteger(claims.nbf) || claims.nbf > Math.floor(now / 1000) + 60)) ||
      claims.exp <= claims.iat ||
      typeof claims.sub !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(claims.sub) ||
      claims.email_verified !== true) return null;
  const email = normalizedEmail(claims.email);
  if (!isAllowedEmail(email, allowlist)) return null;
  const domain = email.split('@')[1];
  // Google is authoritative for Gmail and Google Workspace, not arbitrary
  // third-party addresses attached to consumer Google accounts.
  if (domain !== 'gmail.com' && claims.hd !== domain) return null;
  return { email, sub: claims.sub };
}

function jwtJson(encoded) {
  const padded = encoded.padEnd(Math.ceil(encoded.length / 4) * 4, '=');
  return JSON.parse(Utilities.newBlob(Utilities.base64DecodeWebSafe(padded)).getDataAsString('UTF-8'));
}

function googleKeysFromJwks_(raw) {
  let parsed = raw;
  if (typeof raw === 'string') {
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      return [];
    }
  }
  const keys = parsed && Array.isArray(parsed.keys) ? parsed.keys : [];
  return keys.filter(key => key && key.kty === 'RSA' &&
    (key.use === undefined || key.use === 'sig') &&
    (key.alg === undefined || key.alg === 'RS256') &&
    typeof key.kid === 'string' && key.kid &&
    typeof key.n === 'string' && key.n &&
    typeof key.e === 'string' && key.e);
}

function getGoogleKeys(kid) {
  const properties = PropertiesService.getScriptProperties();
  const stored = googleKeysFromJwks_(properties.getProperty('GOOGLE_JWKS_JSON'));
  if (stored.some(key => key.kid === kid)) return { keys: stored };
  const embedded = googleKeysFromJwks_(EMBEDDED_GOOGLE_JWKS_);
  if (embedded.some(key => key.kid === kid)) return { keys: embedded };
  const cache = CacheService.getScriptCache();
  const cached = googleKeysFromJwks_(cache.get(GOOGLE_JWKS_CACHE_KEY));
  if (cached.some(key => key.kid === kid)) return { keys: cached };
  // Unknown kid: the keys have rotated. Fetch the current JWKS once
  // (the only UrlFetch this verification ever spends) and cache it
  // in the script property (and CacheService) for later sign-ins.
  const response = fetchMetered_(GOOGLE_JWKS_URL, {
    muteHttpExceptions: true,
    followRedirects: false,
  });
  if (response.getResponseCode() !== 200) throw new Error('JWKS unavailable');
  const body = response.getContentText();
  const keys = googleKeysFromJwks_(body);
  if (keys.length === 0) throw new Error('Invalid JWKS');
  try {
    properties.setProperty('GOOGLE_JWKS_JSON', body);
  } catch (err) { /* caching is best-effort; the fetched keys still verify */ }
  const cacheControl = Object.entries(response.getHeaders())
    .find(([key]) => key.toLowerCase() === 'cache-control');
  const maxAge = String(cacheControl?.[1] ?? '').match(/(?:^|[,\s])max-age=(\d+)/i);
  const ttl = /no-(?:store|cache)/i.test(String(cacheControl?.[1] ?? ''))
    ? 0 : Math.min(Number(maxAge?.[1] ?? 60), 300);
  if (ttl > 0) cache.put(GOOGLE_JWKS_CACHE_KEY, body, ttl);
  return { keys };
}
function verifyGoogleIdentity(idToken, settings, now) {
  if (typeof idToken !== 'string' || idToken.length > MAX_ID_TOKEN_LENGTH ||
      !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(idToken)) return null;
  const [encodedHeader, encodedClaims] = idToken.split('.');
  const header = jwtJson(encodedHeader);
  if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' ||
      !/^[\w-]{1,128}$/.test(header.kid) || header.crit !== undefined ||
      header.b64 !== undefined) return null;

  const identity = validGoogleIdentity(jwtJson(encodedClaims), settings.clientId, settings.allowlist, now);
  if (!identity) return null; // Avoid a remote key lookup for clearly ineligible requests.
  const key = getGoogleKeys(header.kid).keys.find(jwk => jwk.kid === header.kid &&
    jwk.kty === 'RSA' && jwk.alg === 'RS256' && jwk.use === 'sig');
  return key && verifyGoogleJwtSignature(idToken, key) ? identity : null;
}

function encodeSessionPayload(object) {
  return Utilities.base64EncodeWebSafe(JSON.stringify(object), Utilities.Charset.UTF_8).replace(/=+$/, '');
}

function sessionSignature(payload, secret) {
  const digest = Utilities.computeHmacSha256Signature('gmail-gas/session/v1:' + payload, secret);
  return Utilities.base64EncodeWebSafe(digest).replace(/=+$/, '');
}

function equalSignature(expected, actual) {
  if (actual.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

function issueSession(identity, secret, now) {
  const exp = now + SESSION_TTL_MS;
  const payload = encodeSessionPayload({ ...identity, iat: now, exp, nonce: Utilities.getUuid() });
  return {
    sessionToken: payload + '.' + sessionSignature(payload, secret),
    expiresAt: new Date(exp).toISOString(),
  };
}

function validateSession(token, settings, now) {
  if (typeof token !== 'string' || token.length > 2048 ||
      !/^[\w-]+\.[\w-]{43}$/.test(token)) return null;
  const [payload, signature] = token.split('.');
  if (!equalSignature(sessionSignature(payload, settings.secret), signature)) return null;
  const { email, sub, iat, exp, share } = jwtJson(payload);
  if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp) ||
      iat > now || exp <= now || exp - iat !== SESSION_TTL_MS ||
      normalizedEmail(email) !== email || !isAllowedEmail(email, settings.allowlist) ||
      typeof sub !== 'string') return null;
  // Sessions exchanged from a share link carry share:true (signed
  // into the payload) so owner-only actions can tell them apart
  // from a Google sign-in session for the same identity.
  return { email, sub, share: share === true, expiresAt: new Date(exp).toISOString() };
}

function authSettings() {
  const properties = PropertiesService.getScriptProperties();
  const clientId = properties.getProperty('GOOGLE_CLIENT_ID')?.trim();
  const allowlist = properties.getProperty('ALLOWED_EMAILS');
  const secret = properties.getProperty('SESSION_SECRET');
  if (!clientId || !allowlist || !secret || secret.trim().length < 32) return null;
  return { clientId, allowlist, secret };
}

function authOutput(value) {
  return ContentService.createTextOutput(JSON.stringify(value))
    .setMimeType(ContentService.MimeType.JSON);
}

const MAX_ITEMS = 20;
const MAX_EXCERPT = 500;

function xmlText(value) {
  return String(value ?? '').replace(/[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/gu, '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

function excerpt(value, limit = MAX_EXCERPT) {
  let result = '';
  let count = 0;
  for (const character of String(value ?? '')) {
    if (count++ === limit) return result + '…';
    result += character;
  }
  return result;
}

// Accept an already-bounded batch of message metadata and plaintext. No I/O.
function rssSnapshot(messages, bodyLimit = MAX_EXCERPT) {
  const seen = new Set();
  const rows = messages.filter(m => m && typeof m.date === 'string')
    .map(m => ({ ...m, timestamp: Date.parse(m.date) }))
    .filter(m => typeof m.id === 'string' && /^[a-zA-Z0-9_-]+$/.test(m.id) && Number.isFinite(m.timestamp))
    .sort((a, b) => b.timestamp - a.timestamp || (a.id < b.id ? -1 : a.id === b.id ? 0 : 1));
  const items = [];
  for (const row of rows) {
    if (seen.has(row.id)) continue;
    seen.add(row.id);
    items.push([
      '<item>',
      '<guid isPermaLink="false">gmail:' + row.id + '</guid>',
      '<title>' + xmlText(row.subject || '（件名なし）') + '</title>',
      // The item link opens the /gmail/ detail screen for this message
      // (sign-in required there). row.id is already restricted to
      // URL-safe characters by the filter above.
      '<link>https://freddiefujiwara.com/gmail/m/' + row.id + '</link>',
      '<dc:creator>' + xmlText(row.from) + '</dc:creator>',
      '<pubDate>' + new Date(row.timestamp).toUTCString() + '</pubDate>',
      // RSS descriptions can contain HTML; escape once for text within HTML
      // and again for the surrounding XML.
      '<description>' + xmlText(xmlText(excerpt(row.body, bodyLimit))) + '</description>',
      '</item>',
    ].join(''));
    if (items.length === MAX_ITEMS) break;
  }
  return '<?xml version="1.0" encoding="UTF-8"?>' +
    '<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>' +
    '<title>Gmail</title><link>https://freddiefujiwara.com/gmail/</link>' +
    '<description>Gmail の新着メール</description>' + items.join('') + '</channel></rss>';
}

// v1 preview has no GmailApp calls, even if enabled by mistake on production.
const RSS_PREVIEW_MESSAGES = [
  { id: 'preview-2', subject: 'RSS 確認用メール 2', from: 'Preview <sender@example.test>',
    date: '2026-11-28T12:10:00Z', body: 'これは架空のメールです。実際の Gmail は参照していません。' },
  { id: 'preview-1', subject: 'RSS 確認用メール 1', from: 'Preview <sender@example.test>',
    date: '2026-11-28T12:00:00Z', body: '再読み込みしても、同じメッセージとして扱われます。' },
];

function rssMode() {
  const mode = PropertiesService.getScriptProperties().getProperty('RSS_MODE');
  return mode === 'fixture' || mode === 'live' ? mode : null;
}

const MAX_RSS_BODY = 4000;

function rssBodyLimit() {
  return PropertiesService.getScriptProperties().getProperty('RSS_BODY') === 'full'
    ? MAX_RSS_BODY : MAX_EXCERPT;
}

// Read-only live fetch: search and message getters never change Gmail state
// (no read-marking, archiving, or labeling). Scope and body size stay
// configuration, with the narrowest values as defaults.
function rssLiveMessages(bodyLimit) {
  const scope = PropertiesService.getScriptProperties().getProperty('RSS_SCOPE');
  const query = scope === 'inbox' ? 'in:inbox' : 'in:inbox is:unread';
  const fetchCap = bodyLimit === MAX_EXCERPT ? MAX_EXCERPT + 100 : MAX_RSS_BODY;
  const messages = [];
  for (const thread of GmailApp.search(query, 0, MAX_ITEMS)) {
    try {
      const threadMessages = thread.getMessages();
      const message = threadMessages[threadMessages.length - 1];
      if (!message) continue;
      messages.push({
        id: message.getId(),
        subject: message.getSubject(),
        from: message.getFrom(),
        date: message.getDate().toISOString(),
        body: String(message.getPlainBody() ?? '').slice(0, fetchCap),
      });
    } catch {
      // Skip a message that cannot be read instead of failing the whole feed.
    }
  }
  return messages;
}

function authorizedRssQuery(event) {
  const queries = event?.parameters;
  if (queries?.o?.length !== 1 || queries.o[0] !== 'rss' || queries?.token?.length !== 1) return false;
  const value = queries.token[0];
  if (typeof value !== 'string' || value.length < 32 || value.length > 512) return false;
  const token = PropertiesService.getScriptProperties().getProperty('RSS_TOKEN');
  if (typeof token !== 'string' || token.length < 32 || token.length > 512) return false;
  // Compare fixed-size HMAC results; keep RSS separate from the web session.
  return equalSignature(sessionSignature('rss/v1', token), sessionSignature('rss/v1', value));
}

// The UrlFetch counts also have a dedicated stats-only token
// (URLFETCH_STATS_TOKEN script property, same pattern as ai-gas):
// a collector holding only that token can read
// action=urlfetch_stats without a live owner session, and the
// token opens nothing else. It fails closed while the property
// is unset or empty; owner-session authentication keeps working
// as before, and share-link sessions still do not qualify.
function urlFetchStatsTokenOk(body) {
  const expected = PropertiesService.getScriptProperties()
    .getProperty('URLFETCH_STATS_TOKEN');
  const provided = body.token;
  // Compare fixed-size HMAC results, like the RSS token above.
  return typeof expected === 'string' && expected.length > 0 &&
    typeof provided === 'string' && provided.length > 0 &&
    equalSignature(sessionSignature('urlfetch-stats/v1', expected),
      sessionSignature('urlfetch-stats/v1', provided));
}

function doGetInner_(event) {
  try {
    const payload = zePayloadOutput(event);
    if (payload) {
      return ContentService.createTextOutput(payload).setMimeType(ContentService.MimeType.JSON);
    }
  } catch {
    // A failed ze payload lookup falls through to the plain denial.
  }
  try {
    const mode = rssMode();
    if (mode && authorizedRssQuery(event)) {
      const bodyLimit = rssBodyLimit();
      const messages = mode === 'fixture' ? RSS_PREVIEW_MESSAGES : rssLiveMessages(bodyLimit);
      return ContentService.createTextOutput(rssSnapshot(messages, bodyLimit))
        .setMimeType(ContentService.MimeType.RSS);
    }
  } catch {
    // No credential or data is returned when configuration or verification fails.
  }
  return authOutput({ ok: false });
}

function doGet(event) {
  try {
    return doGetInner_(event);
  } finally {
    flushUrlFetchCountAtExit_();
  }
}

const COMPOSE_CONFIRM_WINDOW_MS = 5 * 60 * 1000;

function composeMode() {
  const props = PropertiesService.getScriptProperties();
  const mode = props.getProperty('COMPOSE_MODE');
  if (mode === 'preview') return { mode };
  if (mode !== 'send') return null;
  // The recipient is chosen freely in the form (the owner decided this
  // on 2026-11-29). The remaining guards are the allowlisted login,
  // the prepare/confirm proof, and the audited send log with its
  // duplicate window, so send mode still requires the log sheet.
  const logId = props.getProperty('COMPOSE_SEND_LOG_ID');
  if (!/^[\w-]{20,120}$/.test(logId || '')) return null;
  return { mode, logId };
}

const ADDRESS_PATTERN = /^([A-Z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Z0-9!#$%&'*+/=?^_`{|}~-]+)*)@([A-Z0-9](?:[A-Z0-9-]*[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]*[A-Z0-9])?)+)$/i;

function validAddress(value) {
  const address = ADDRESS_PATTERN.exec(value);
  return !!address && address[1].length <= 64 && value.length <= 254 &&
    !address[2].split('.').some(part => part.length > 63);
}

// A short comma-separated address list (the CC field): the normalized
// list, '' for an absent field, or null when invalid.
function addressList(value) {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string') return null;
  const parts = value.split(',').map(part => part.trim()).filter(Boolean);
  if (parts.length === 0) return '';
  if (parts.length > 5 || parts.some(part => !validAddress(part))) return null;
  return parts.join(', ');
}

function accountEmail() {
  try {
    return Session.getEffectiveUser().getEmail() || '';
  } catch {
    return '';
  }
}

// Anonymous web app execution gives Session.getEffectiveUser() no
// email, so the account address cannot always be read from the
// runtime. When ALLOWED_EMAILS holds exactly one address, that is
// the account this project sends as; with several, there is no
// safe guess and callers must fail closed (same rule as
// imessageRecipient below).
function soleAllowedEmail() {
  const allowlist = PropertiesService.getScriptProperties().getProperty('ALLOWED_EMAILS');
  if (typeof allowlist !== 'string') return null;
  const addresses = [...new Set(allowlist.split(/[\s,;]+/)
    .map(value => normalizedEmail(value)).filter(Boolean))];
  return addresses.length === 1 ? addresses[0] : null;
}

// The ze.gs sender addresses the owner may pick from, as full addresses.
// The list itself lives in a script property so no alias list or
// home-server detail is baked into this public repository.
function zeSenderAddresses() {
  const raw = PropertiesService.getScriptProperties().getProperty('ZE_LOCAL_PARTS');
  if (!raw) return [];
  return raw.split(',').map(part => part.trim().toLowerCase())
    .filter(part => /^[a-z0-9][a-z0-9._-]{0,62}$/.test(part))
    .map(part => part + '@ze.gs');
}

// The From field: the account address itself (sent by Gmail, as before),
// or one of the ze.gs sender addresses (sent through the home server).
// An absent field keeps the historical Gmail route.
function senderChoice(value) {
  if (value === undefined || value === null || value === '') return { from: '', route: 'gmail' };
  if (typeof value !== 'string') return null;
  const from = value.trim().toLowerCase();
  if (!validAddress(from)) return null;
  const account = accountEmail().toLowerCase() || soleAllowedEmail() || '';
  if (account && from === account) return { from, route: 'gmail' };
  if (from.endsWith('@ze.gs')) {
    const known = zeSenderAddresses();
    if (known.length > 0 && !known.includes(from)) return null;
    return { from, route: 'ze' };
  }
  return null;
}

function composeDraft(body) {
  if (typeof body.to !== 'string' || typeof body.subject !== 'string' ||
      typeof body.message !== 'string') return null;
  const to = body.to.trim();
  const subject = body.subject.trim();
  const message = body.message;
  if (!validAddress(to) ||
      !subject || subject.length > 160 || /[\x00-\x1f\x7f]/.test(body.subject) ||
      !message.trim() || message.length > MAX_MESSAGE_LENGTH || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(message)) return null;
  const cc = addressList(body.cc);
  if (cc === null) return null;
  const sender = senderChoice(body.from);
  if (!sender) return null;
  return { to, subject, message, cc, from: sender.from, route: sender.route };
}

function composeSignature(mode, deadline, sessionToken, draft, secret) {
  const data = JSON.stringify([mode, deadline, sessionToken, draft.to, draft.subject, draft.message, draft.cc || '', draft.from || '']);
  const mac = Utilities.computeHmacSha256Signature('gmail-gas/compose/v2:' + data, secret);
  return Utilities.base64EncodeWebSafe(mac).replace(/=+$/, '');
}

const SEND_LOG_NAME = 'send_log';
const SEND_LOG_COLUMNS = ['attempt_id', 'draft_fingerprint', 'time', 'source', 'recipient', 'subject', 'status'];
const SEND_DUPLICATE_WINDOW_MS = 15 * 60 * 1000;

function openSendLog(logId) {
  const spreadsheet = SpreadsheetApp.openById(logId);
  let sheet = spreadsheet.getSheetByName(SEND_LOG_NAME);
  if (!sheet) sheet = spreadsheet.insertSheet(SEND_LOG_NAME);
  if (sheet.getLastRow() === 0) {
    sheet.appendRow(SEND_LOG_COLUMNS);
  } else {
    const columns = sheet.getRange(1, 1, 1, SEND_LOG_COLUMNS.length).getValues()[0];
    if (!SEND_LOG_COLUMNS.every((name, i) => columns[i] === name)) throw new Error('Unexpected send log schema');
  }
  return sheet;
}

function textCell(value) {
  return "'" + value; // Treat recipient and subject as literal spreadsheet text.
}

// ------------------------------------------------------------- ze route
// Mail whose From is a ze.gs address is sent by the home server instead
// of Gmail: the payload is staged in the script cache under the attempt
// id, the server pulls it (the ze_payload GET), sends it, and reports
// the outcome back (ze_report). Every endpoint and token lives in a
// script property; nothing about the home server is in this repository.
const ZE_ATTEMPT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

// The base64url confirmation MAC may start with '-' or '_'. Keep existing
// valid attempt IDs unchanged, but use a safe ID for the transport and log.
// The original proof is still validated against the signed draft.
function sendAttemptId(route, proof) {
  return route === 'ze' && !ZE_ATTEMPT_PATTERN.test(proof) ? 'z-' + proof : proof;
}

function zeSettings() {
  const props = PropertiesService.getScriptProperties();
  const token = props.getProperty('ZE_TOKEN');
  const sendUrl = props.getProperty('ZE_SEND_URL');
  const apiToken = props.getProperty('HOME_API_TOKEN');
  if (!token || !sendUrl || !apiToken) return null;
  return { token, sendUrl, apiToken };
}

function zeAuthorized(given) {
  const settings = zeSettings();
  return !!settings && typeof given === 'string' &&
    given.length === settings.token.length && equalSignature(settings.token, given);
}

function stageZePayload(attempt, payload) {
  CacheService.getScriptCache().put('ze:' + attempt, JSON.stringify(payload), 21600);
}

// Ask the home server to send the staged payload. A 200 only means the
// command was accepted; the outcome arrives later via ze_report, so the
// caller keeps the send log row 'pending' until then.
function callZeSend(attempt) {
  const settings = zeSettings();
  if (!settings) return 'unknown';
  try {
    const response = fetchMetered_(settings.sendUrl.replace(/\/+$/, '') + '/' + encodeURIComponent(attempt), {
      method: 'get',
      headers: { 'X-Api-Token': settings.apiToken },
      muteHttpExceptions: true,
    });
    return response.getResponseCode() === 200 ? 'pending' : 'failed';
  } catch {
    return 'unknown';
  }
}

function zePayloadOutput(event) {
  const attempt = event?.parameter?.attempt;
  if (typeof attempt !== 'string' || !ZE_ATTEMPT_PATTERN.test(attempt) ||
      !zeAuthorized(event?.parameter?.token)) return null;
  return CacheService.getScriptCache().get('ze:' + attempt);
}

function findSendRow(sheet, attempt) {
  const last = sheet.getLastRow();
  if (last <= 1) return 0;
  const matches = sheet.getRange(2, 1, last - 1, 1)
    .createTextFinder(attempt).matchEntireCell(true).matchCase(true).findAll();
  return matches.length > 0 ? matches[0].getRow() : 0;
}

function zeReport(body) {
  if (!zeAuthorized(body?.token)) return { ok: false };
  if (typeof body.attempt !== 'string' || !ZE_ATTEMPT_PATTERN.test(body.attempt) ||
      !['sent', 'failed'].includes(body.status)) return { ok: false };
  const config = composeMode();
  if (!config || !config.logId) return { ok: false };
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(1500)) return { ok: false };
  try {
    const sheet = openSendLog(config.logId);
    const row = findSendRow(sheet, body.attempt);
    if (!row) return { ok: false };
    const state = sheet.getRange(row, SEND_LOG_COLUMNS.length).getValues()[0][0];
    if (state === 'sent') return { ok: true }; // Idempotent: a sent report is final.
    sheet.getRange(row, SEND_LOG_COLUMNS.length).setValue(body.status);
    SpreadsheetApp.flush();
    return { ok: true };
  } finally {
    lock.releaseLock();
  }
}

// Session-authenticated: the /gmail screen polls this after a ze-route
// send to learn the outcome recorded by ze_report.
function sendStatus(body) {
  if (typeof body.attempt !== 'string' || !ZE_ATTEMPT_PATTERN.test(body.attempt)) return { ok: false };
  const config = composeMode();
  if (!config || !config.logId) return { ok: false };
  const sheet = openSendLog(config.logId);
  const row = findSendRow(sheet, body.attempt);
  if (!row) return { ok: false, error: 'not_found' };
  return { ok: true, status: String(sheet.getRange(row, SEND_LOG_COLUMNS.length).getValues()[0]?.[0] || '') };
}

function threadHeadersOf(message) {
  let raw = '';
  try { raw = message.getRawContent() || ''; } catch { raw = ''; }
  const header = name => {
    const match = new RegExp('^' + name + ':[ \\t]*([^\\r\\n]+(?:\\r?\\n[ \\t]+[^\\r\\n]+)*)', 'mi').exec(raw);
    return match ? match[1].replace(/\r?\n[ \t]+/g, ' ').trim() : '';
  };
  const messageId = header('Message-ID').replace(/^<|>$/g, '');
  const references = header('References');
  return {
    inReplyTo: messageId,
    references: [references, messageId ? '<' + messageId + '>' : ''].filter(Boolean).join(' '),
  };
}

function dispatchCompose(draft, proof, settings, config, deadline) {
  const attempt = sendAttemptId(draft.route, proof);
  const unknown = { ok: false, error: 'delivery_unconfirmed' };
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(1500)) return { ok: false, error: 'busy' };
  try {
    const now = Date.now();
    if (deadline <= now) return { ok: false, error: 'confirmation_required' };
    const sheet = openSendLog(config.logId);
    const fingerprint = composeSignature('dedupe', 0, '', { ...draft, to: normalizedEmail(draft.to) }, settings.secret);
    const last = sheet.getLastRow();
    if (last > 1) {
      const matching = sheet.getRange(2, 2, last - 1, 1)
        .createTextFinder(fingerprint).matchEntireCell(true).matchCase(true).findAll();
      for (const match of matching) {
        const [previousAttempt, , timestamp, , , , state] = sheet.getRange(match.getRow(), 1, 1, SEND_LOG_COLUMNS.length).getValues()[0];
        // A prior ambiguous attempt is never silently retried, even with a new proof.
        if (state !== 'sent') return unknown;
        if (previousAttempt === attempt || now - new Date(timestamp).getTime() < SEND_DUPLICATE_WINDOW_MS) {
          return { ok: true, mode: 'send', sent: true, duplicate: true };
        }
      }
    }
    const row = last + 1;
    sheet.appendRow([attempt, fingerprint, new Date(now), 'compose', textCell(draft.to), textCell(draft.subject), 'pending']);
    // Reserve durably before calling Gmail; a crash leaves a conservative refusal.
    SpreadsheetApp.flush();
    let state = 'sent';
    if (draft.route === 'ze') {
      stageZePayload(attempt, {
        from: draft.from, to: draft.to, cc: draft.cc, subject: draft.subject, message: draft.message,
        inReplyTo: '', references: '',
      });
      state = callZeSend(attempt);
    } else {
      try {
        if (draft.cc) GmailApp.sendEmail(draft.to, draft.subject, draft.message, { cc: draft.cc });
        else GmailApp.sendEmail(draft.to, draft.subject, draft.message);
      } catch {
        state = 'unknown';
      }
    }
    try {
      if (sheet.getRange(row, 1).getValues()[0]?.[0] !== attempt) return unknown;
      sheet.getRange(row, SEND_LOG_COLUMNS.length).setValue(state);
      SpreadsheetApp.flush();
    } catch {
      return unknown;
    }
    if (state === 'pending') return { ok: true, mode: 'send', sent: 'pending', attempt };
    if (state === 'failed') return { ok: false, error: 'delivery_failed' };
    return state === 'sent' ? { ok: true, mode: 'send', sent: true } : unknown;
  } finally {
    lock.releaseLock();
  }
}

function runCompose(body, session, settings, now) {
  const config = composeMode();
  if (!config) return { ok: false };
  const { mode } = config;
  if (body.action === 'compose_status') return { ok: true, mode, account: accountEmail(), zeSenders: zeSenderAddresses() };
  const draft = composeDraft(body);
  if (!draft) return { ok: false, error: 'invalid_draft' };
  if (body.action === 'prepare_compose') {
    const deadline = Math.min(now + COMPOSE_CONFIRM_WINDOW_MS, Date.parse(session.expiresAt));
    const mac = composeSignature(mode, deadline, body.sessionToken, draft, settings.secret);
    return { ok: true, mode, confirmation: deadline + '.' + mac };
  }
  const confirmation = typeof body.confirmation === 'string' &&
    /^(\d{13})\.([\w-]{43})$/.exec(body.confirmation);
  if (!confirmation || Number(confirmation[1]) <= now) return { ok: false, error: 'confirmation_required' };
  const mac = composeSignature(mode, Number(confirmation[1]), body.sessionToken, draft, settings.secret);
  if (!equalSignature(mac, confirmation[2])) return { ok: false, error: 'confirmation_required' };
  if (mode === 'preview') return { ok: true, mode, sent: false };
  return dispatchCompose(draft, mac, settings, config, Number(confirmation[1]));
}

const DETAIL_BODY_LIMIT = 100000;
const DETAIL_ACTIONS = ['message_detail', 'prepare_reply', 'confirm_reply'];
const READ_ACTIONS = ['search_threads', 'thread_detail'];
// Read-only peeks for the WebMCP tools: same session check and same
// payload as thread_detail / message_detail, but they never mark
// mail read. Opening mail on screen keeps marking it read.
const PEEK_ACTIONS = ['peek_thread', 'peek_message'];
const SHARE_ACTIONS = ['validate_share', 'issue_share_link'];
// Cap concurrent thread reads so a full list page has less work to finish.
const SEARCH_PAGE_SIZE = 10;
const SEARCH_WINDOW_SIZE = 200;
const SEARCH_FETCH_LIMIT = 500;
const SEARCH_MAX_PAGE = 100;
const SEARCH_QUERY_LIMIT = 200;
const SEARCH_SNIPPET_LIMIT = 100;

function validMessageId(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{1,100}$/.test(value);
}

function loadMessage(messageId) {
  try {
    return GmailApp.getMessageById(messageId) || null;
  } catch {
    return null;
  }
}

// CC / Reply-To are detail-only headers; a failure reading them must
// not take down the whole detail response.
function detailHeader(message, getter) {
  try {
    return message[getter]() || '';
  } catch {
    return '';
  }
}

// Opening a mail in /gmail/ marks it read (owner decision
// 2026-12-14). A failure to mark must not take down the detail
// response; the returned isUnread then stays as Gmail reports it.
function markReadQuietly(target) {
  try {
    target.markRead();
    return true;
  } catch {
    return false;
  }
}

// Detail for the /gmail/ detail screen. Opening it marks the
// message read; no other mailbox state changes. With peek, nothing
// is marked read (the WebMCP read-only tools).
function messageDetail(body, peek = false) {
  if (!validMessageId(body.messageId)) return { ok: false, error: 'invalid_message' };
  const message = loadMessage(body.messageId);
  if (!message) return { ok: false, error: 'not_found' };
  const markedRead = peek ? false : markReadQuietly(message);
  const plain = message.getPlainBody() || '';
  const truncated = plain.length > DETAIL_BODY_LIMIT;
  return {
    ok: true,
    message: {
      id: message.getId(),
      threadId: message.getThread().getId(),
      subject: message.getSubject() || '',
      from: message.getFrom() || '',
      to: message.getTo() || '',
      cc: detailHeader(message, 'getCc'),
      replyTo: detailHeader(message, 'getReplyTo'),
      date: message.getDate().toISOString(),
      body: truncated ? plain.slice(0, DETAIL_BODY_LIMIT) : plain,
      truncated,
      isUnread: markedRead ? false : message.isUnread(),
    },
  };
}

function replySubjectOf(subject) {
  const base = typeof subject === 'string' ? subject.trim() : '';
  if (!base) return 'Re:';
  return /^re\s*:/i.test(base) ? base : 'Re: ' + base;
}

function replyDraft(body) {
  if (!validMessageId(body.messageId) || typeof body.message !== 'string') return null;
  const message = body.message;
  if (!message.trim() || message.length > MAX_MESSAGE_LENGTH ||
      /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(message)) return null;
  const cc = addressList(body.cc);
  if (cc === null) return null;
  const sender = senderChoice(body.from);
  if (!sender) return null;
  return { messageId: body.messageId, message, cc, from: sender.from, route: sender.route };
}

// When the client does not pick a sender for a reply, answer from the
// ze.gs alias the original mail was addressed to, when there is one:
// that is the address the correspondent already uses for the owner.
function deriveReplySender(message) {
  let haystack = '';
  try {
    haystack = ((message.getTo() || '') + ',' + (message.getCc() || '')).toLowerCase();
  } catch {
    return '';
  }
  const known = zeSenderAddresses();
  const candidates = known.length > 0 ? known :
    [...haystack.matchAll(/([a-z0-9][a-z0-9._-]{0,62}@ze\.gs)/g)].map(match => match[1]);
  return candidates.find(address => haystack.includes(address)) || '';
}

// The proof binds the reply to the message it answers: the recipient
// and subject are re-derived from that message on the server at both
// prepare and confirm time, never taken from the client.
function replySignature(mode, deadline, sessionToken, draft, target, secret) {
  const data = JSON.stringify([mode, deadline, sessionToken, draft.messageId, target.to, target.subject, draft.message, draft.cc || '', draft.from || '']);
  const mac = Utilities.computeHmacSha256Signature('gmail-gas/reply/v1:' + data, secret);
  return Utilities.base64EncodeWebSafe(mac).replace(/=+$/, '');
}

function dispatchReply(draft, target, proof, settings, config, deadline) {
  const attempt = sendAttemptId(draft.route, proof);
  const unknown = { ok: false, error: 'delivery_unconfirmed' };
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(1500)) return { ok: false, error: 'busy' };
  try {
    const now = Date.now();
    if (deadline <= now) return { ok: false, error: 'confirmation_required' };
    const sheet = openSendLog(config.logId);
    const fingerprint = replySignature('dedupe', 0, '', draft, target, settings.secret);
    const last = sheet.getLastRow();
    if (last > 1) {
      const matching = sheet.getRange(2, 2, last - 1, 1)
        .createTextFinder(fingerprint).matchEntireCell(true).matchCase(true).findAll();
      for (const match of matching) {
        const [previousAttempt, , timestamp, , , , state] = sheet.getRange(match.getRow(), 1, 1, SEND_LOG_COLUMNS.length).getValues()[0];
        // A prior ambiguous attempt is never silently retried, even with a new proof.
        if (state !== 'sent') return unknown;
        if (previousAttempt === attempt || now - new Date(timestamp).getTime() < SEND_DUPLICATE_WINDOW_MS) {
          return { ok: true, mode: 'send', sent: true, duplicate: true };
        }
      }
    }
    const row = last + 1;
    sheet.appendRow([attempt, fingerprint, new Date(now), 'reply', textCell(target.to), textCell(target.subject), 'pending']);
    // Reserve durably before calling Gmail; a crash leaves a conservative refusal.
    SpreadsheetApp.flush();
    let state = 'sent';
    if (draft.route === 'ze') {
      const headers = threadHeadersOf(target.message);
      stageZePayload(attempt, {
        from: draft.from, to: target.to, cc: draft.cc, subject: target.subject, message: draft.message,
        inReplyTo: headers.inReplyTo, references: headers.references,
      });
      state = callZeSend(attempt);
    } else {
      try {
        if (draft.cc) target.message.reply(draft.message, { cc: draft.cc });
        else target.message.reply(draft.message);
      } catch {
        state = 'unknown';
      }
    }
    try {
      if (sheet.getRange(row, 1).getValues()[0]?.[0] !== attempt) return unknown;
      sheet.getRange(row, SEND_LOG_COLUMNS.length).setValue(state);
      SpreadsheetApp.flush();
    } catch {
      return unknown;
    }
    if (state === 'pending') return { ok: true, mode: 'send', sent: 'pending', attempt };
    if (state === 'failed') return { ok: false, error: 'delivery_failed' };
    return state === 'sent' ? { ok: true, mode: 'send', sent: true } : unknown;
  } finally {
    lock.releaseLock();
  }
}

function runReply(body, session, settings, now) {
  if (body.action === 'message_detail') return messageDetail(body);
  const config = composeMode();
  if (!config) return { ok: false };
  const { mode } = config;
  const draft = replyDraft(body);
  if (!draft) return { ok: false, error: 'invalid_draft' };
  const message = loadMessage(draft.messageId);
  if (!message) return { ok: false, error: 'not_found' };
  const target = { message, to: message.getFrom() || '', subject: replySubjectOf(message.getSubject()) };
  if (!draft.from) {
    const derived = deriveReplySender(message);
    if (derived) { draft.from = derived; draft.route = 'ze'; }
  }
  if (body.action === 'prepare_reply') {
    const deadline = Math.min(now + COMPOSE_CONFIRM_WINDOW_MS, Date.parse(session.expiresAt));
    const mac = replySignature(mode, deadline, body.sessionToken, draft, target, settings.secret);
    return {
      ok: true, mode,
      preview: { to: target.to, subject: target.subject, message: draft.message, from: draft.from, cc: draft.cc },
      confirmation: deadline + '.' + mac,
    };
  }
  const confirmation = typeof body.confirmation === 'string' &&
    /^(\d{13})\.([\w-]{43})$/.exec(body.confirmation);
  if (!confirmation || Number(confirmation[1]) <= now) return { ok: false, error: 'confirmation_required' };
  const mac = replySignature(mode, Number(confirmation[1]), body.sessionToken, draft, target, settings.secret);
  if (!equalSignature(mac, confirmation[2])) return { ok: false, error: 'confirmation_required' };
  if (mode === 'preview') return { ok: true, mode, sent: false };
  return dispatchReply(draft, target, mac, settings, config, Number(confirmation[1]));
}

// ------------------------------------------------------------- search & thread

// The search scope defaults to all mail (the owner decided this on
// 2026-12-04): a typed query is passed to Gmail exactly as written,
// with no implicit inbox restriction, and an empty query searches
// anywhere except spam and trash, mirroring Gmail's "All Mail".
// Searching never marks messages read; only opening a thread or a
// message detail does (see threadDetail / messageDetail).
function searchRequest(body) {
  if (body.query !== undefined && typeof body.query !== 'string') return null;
  const query = typeof body.query === 'string' ? body.query.trim() : '';
  if (query.length > SEARCH_QUERY_LIMIT || /[\x00-\x1f\x7f]/.test(query)) return null;
  const page = body.page === undefined ? 0 : body.page;
  if (!Number.isSafeInteger(page) || page < 0 || page > SEARCH_MAX_PAGE) return null;
  return { query: query || 'in:anywhere -in:spam -in:trash', page };
}

// Metadata only: the body text never leaves through the list, just a
// short snippet of the newest message, like the RSS excerpt.
function threadSummary(thread) {
  const messages = thread.getMessages();
  if (!messages || messages.length === 0) return null;
  const last = messages[messages.length - 1];
  const plain = String(last.getPlainBody() ?? '').replace(/\s+/g, ' ').trim();
  let hasAttachment = false;
  try {
    hasAttachment = (last.getAttachments({ includeInlineImages: false }) || []).length > 0;
  } catch {
    // The flag is decorative; the summary itself must not fail over it.
  }
  return {
    threadId: thread.getId(),
    subject: thread.getFirstMessageSubject() || '',
    from: last.getFrom() || '',
    date: last.getDate().toISOString(),
    snippet: excerpt(plain, SEARCH_SNIPPET_LIMIT),
    messageCount: messages.length,
    isUnread: messages.some(message => message.isUnread()),
    hasAttachment,
  };
}

const API_MESSAGES_URL = 'https://gmail.googleapis.com/gmail/v1/users/me/messages';
const API_MESSAGES_PER_PAGE = 250;
const API_MAX_PAGES = 3;

// The Gmail API lists messages newest first, so the first occurrence
// of each thread in that stream is the thread's newest message: the
// stream order is exactly the thread order the list needs, without
// per-thread date lookups. Returns null when the API cannot be used,
// so the caller can fall back to ordering GmailApp results itself.
function apiThreadOrder(query, pageStart) {
  const needed = pageStart + SEARCH_PAGE_SIZE + 1;
  const ids = [];
  const seen = new Set();
  let pageToken = '';
  try {
    for (let page = 0; page < API_MAX_PAGES && ids.length < needed; page++) {
      const url = API_MESSAGES_URL +
        '?maxResults=' + API_MESSAGES_PER_PAGE +
        '&q=' + encodeURIComponent(query) +
        (pageToken ? '&pageToken=' + encodeURIComponent(pageToken) : '');
      const response = fetchMetered_(url, {
        headers: { Authorization: 'Bearer ' + ScriptApp.getOAuthToken() },
        muteHttpExceptions: true,
      });
      if (response.getResponseCode() !== 200) return null;
      const data = JSON.parse(response.getContentText());
      for (const message of data.messages || []) {
        if (!seen.has(message.threadId)) {
          seen.add(message.threadId);
          ids.push(message.threadId);
        }
      }
      pageToken = data.nextPageToken || '';
      if (!pageToken) break;
    }
  } catch {
    return null;
  }
  return { ids, hasMore: ids.length > pageStart + SEARCH_PAGE_SIZE || !!pageToken };
}

const API_THREADS_URL = 'https://gmail.googleapis.com/gmail/v1/users/me/threads/';
const THREAD_SUMMARY_QUERY = '?format=metadata&metadataHeaders=Subject&metadataHeaders=From' +
  '&fields=' + encodeURIComponent('id,messages(internalDate,labelIds,snippet,payload(headers(name,value),parts(filename)))');

function apiHeader(message, name) {
  for (const header of message?.payload?.headers || []) {
    if (String(header.name || '').toLowerCase() === name) return header.value || '';
  }
  return '';
}

function apiThreadSummary(data) {
  const messages = data?.messages || [];
  if (messages.length === 0) return null;
  const last = messages[messages.length - 1];
  const snippet = String(last.snippet || '')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');
  return {
    threadId: data.id,
    subject: apiHeader(messages[0], 'subject'),
    from: apiHeader(last, 'from'),
    date: new Date(Number(last.internalDate)).toISOString(),
    snippet: excerpt(snippet, SEARCH_SNIPPET_LIMIT),
    messageCount: messages.length,
    isUnread: messages.some(message => (message.labelIds || []).includes('UNREAD')),
    hasAttachment: (last.payload?.parts || []).some(part => !!part.filename),
  };
}

const API_BATCH_URL = 'https://gmail.googleapis.com/batch';
const API_BATCH_BOUNDARY = 'gmail_gas_batch_boundary';

// Keep the batch on the fast path. If it throws, every row can fall
// back to GmailApp; HTTP failures in a batch are handled per row.
// The whole page goes in ONE UrlFetch call to the Gmail API batch
// endpoint: fetchAll counts every sub-request against the
// account-wide UrlFetch daily quota (20,000/day, shared by every
// script on the account), the batch endpoint counts once. A
// batch-level failure falls back to the per-thread fetchAll.
function fetchThreadMetadata(ids) {
  return fetchThreadMetadataBatch(ids) || fetchThreadMetadataEach(ids);
}

function fetchThreadMetadataEach(ids) {
  try {
    const token = ScriptApp.getOAuthToken();
    return fetchAllMetered_(ids.map(id => ({
      url: API_THREADS_URL + encodeURIComponent(id) + THREAD_SUMMARY_QUERY,
      headers: { Authorization: 'Bearer ' + token },
      muteHttpExceptions: true,
    })));
  } catch {
    return [];
  }
}

function fetchThreadMetadataBatch(ids) {
  try {
    const token = ScriptApp.getOAuthToken();
    const parts = ids.map((id, index) =>
      '--' + API_BATCH_BOUNDARY + '\r\n' +
      'Content-Type: application/http\r\n' +
      'Content-ID: <item' + index + '>\r\n\r\n' +
      'GET /gmail/v1/users/me/threads/' + encodeURIComponent(id) + THREAD_SUMMARY_QUERY + ' HTTP/1.1\r\n' +
      'Host: gmail.googleapis.com\r\n\r\n');
    const response = fetchMetered_(API_BATCH_URL, {
      method: 'post',
      headers: { Authorization: 'Bearer ' + token },
      contentType: 'multipart/mixed; boundary=' + API_BATCH_BOUNDARY,
      payload: parts.join('') + '--' + API_BATCH_BOUNDARY + '--\r\n',
      muteHttpExceptions: true,
    });
    if (response.getResponseCode() !== 200) return null;
    return parseBatchResponse(response, ids.length);
  } catch {
    return null;
  }
}

// Splits a multipart batch response into per-request stubs with the
// same shape readThreadMetadata consumes. Parts are matched by the
// Content-ID echoed from the request; a part that cannot be parsed
// stays undefined, which the caller treats as a per-row failure.
function parseBatchResponse(response, count) {
  const headers = response.getHeaders() || {};
  const contentType = String(headers['Content-Type'] || headers['content-type'] || '');
  const boundaryMatch = contentType.match(/boundary="?([^";]+)"?/);
  if (!boundaryMatch) return null;
  const segments = String(response.getContentText() || '').split('--' + boundaryMatch[1]);
  const results = new Array(count).fill(undefined);
  let found = 0;
  for (const segment of segments) {
    const idMatch = segment.match(/Content-ID:\s*<response-item(\d+)>/i);
    const statusMatch = segment.match(/HTTP\/1\.1 (\d{3})/);
    if (!idMatch || !statusMatch) continue;
    const index = Number(idMatch[1]);
    if (index >= count) continue;
    const bodyStart = segment.indexOf('\r\n\r\n', statusMatch.index);
    const body = bodyStart < 0 ? '' : segment.slice(bodyStart + 4).replace(/\s+$/, '');
    const code = Number(statusMatch[1]);
    results[index] = {
      getResponseCode: () => code,
      getContentText: () => body,
    };
    found++;
  }
  return found > 0 ? results : null;
}

function readThreadMetadata(response, threadId) {
  try {
    const status = response?.getResponseCode();
    if (status === 404) return null; // Removed between listing and loading.
    if (status === 200) {
      const data = JSON.parse(response.getContentText());
      if (data?.id === threadId) return apiThreadSummary(data) || undefined;
    }
  } catch {
    // An unusable response gets the same fallback as an HTTP error.
  }
  return undefined;
}

function threadSummaries(ids) {
  if (ids.length === 0) return [];
  const responses = fetchThreadMetadata(ids);
  const summaries = [];
  for (let i = 0; i < ids.length; i++) {
    const id = ids[i];
    const summary = readThreadMetadata(responses[i], id);
    if (summary === null) continue;
    if (summary !== undefined) {
      summaries.push(summary);
      continue;
    }
    try {
      const thread = GmailApp.getThreadById(id);
      const fallback = thread && threadSummary(thread);
      if (!fallback) return null;
      summaries.push(fallback);
    } catch {
      return null;
    }
  }
  return summaries;
}


// The four views the /gmail chips offer, as normalized search
// queries. They are cached lazily in CacheService for 10 minutes:
// the first search after expiry pays the live fetch and stores the
// page; repeats within the TTL are free, and nothing is fetched
// while nobody is looking. There is deliberately no background
// refresh — the previous design warmed a spreadsheet cache from a
// time-driven trigger around the clock and, on 2026-12-05,
// exhausted the account-wide UrlFetch daily quota (20,000 calls,
// shared by every script on the account), even though the cache
// barely beat the live API path (both are bounded below by the
// /exec round trip). Any other query stays on the live path, and
// an explicit fresh request bypasses the read and re-stores.
const LIST_CACHE_VIEWS = [
  'in:anywhere -in:spam -in:trash',
  'in:inbox',
  'is:unread',
  'has:attachment',
];
const LIST_CACHE_TTL_SECONDS = 600;

function listCacheKey(query, page) {
  return 'list:' + page + ':' + query;
}

function readListCache(query, page) {
  try {
    const raw = CacheService.getScriptCache().get(listCacheKey(query, page));
    if (!raw) return null;
    const data = JSON.parse(raw);
    if (!data || !Array.isArray(data.threads) || !Number.isFinite(data.at)) return null;
    return {
      ok: true,
      page,
      pageSize: SEARCH_PAGE_SIZE,
      hasMore: data.hasMore === true,
      threads: data.threads,
      cached: true,
      cachedAt: new Date(data.at).toISOString(),
    };
  } catch {
    return null;
  }
}

function writeListCache(query, page, result) {
  try {
    CacheService.getScriptCache().put(
      listCacheKey(query, page),
      JSON.stringify({ at: Date.now(), hasMore: result.hasMore, threads: result.threads }),
      LIST_CACHE_TTL_SECONDS);
  } catch {
    // The cache is best-effort; a failed put changes nothing.
  }
}

function searchThreads(body) {
  const request = searchRequest(body);
  if (!request) return { ok: false, error: 'invalid_query' };
  const cacheable = LIST_CACHE_VIEWS.includes(request.query);
  if (cacheable && body.fresh !== true) {
    const cached = readListCache(request.query, request.page);
    if (cached) return cached;
  }
  const result = liveSearchThreads(request);
  if (cacheable && result.ok) writeListCache(request.query, request.page, result);
  return result;
}

function liveSearchThreads(request) {
  const pageStart = request.page * SEARCH_PAGE_SIZE;
  const ordered = apiThreadOrder(request.query, pageStart);
  if (ordered) {
    const pageIds = ordered.ids.slice(pageStart, pageStart + SEARCH_PAGE_SIZE);
    const threads = threadSummaries(pageIds);
    if (threads === null) return { ok: false, error: 'search_failed' };
    return {
      ok: true,
      page: request.page,
      pageSize: SEARCH_PAGE_SIZE,
      hasMore: ordered.hasMore,
      threads,
    };
  }
  return searchThreadsViaApp(request);
}

function searchThreadsViaApp(request) {
  // GmailApp.search does not order threads by their newest message (a
  // thread can sit at the position of its first message), so paging in
  // that order buries active threads on later pages. Fetch a window of
  // threads from the top, order them by last message date (a cheap call
  // that needs no message bodies), cut the page, and only then build
  // summaries for the threads on it. Very deep pages (window over the
  // fetch limit) keep the offset fetch and sort within the page.
  const pageStart = request.page * SEARCH_PAGE_SIZE;
  const fetchCount = Math.max(pageStart + SEARCH_PAGE_SIZE, SEARCH_WINDOW_SIZE);
  const windowed = fetchCount <= SEARCH_FETCH_LIMIT;
  let threads;
  try {
    threads = GmailApp.search(
      request.query,
      windowed ? 0 : pageStart,
      windowed ? fetchCount : SEARCH_PAGE_SIZE,
    );
  } catch {
    return { ok: false, error: 'search_failed' };
  }
  const dated = [];
  for (const thread of threads || []) {
    try {
      dated.push({ thread, last: thread.getLastMessageDate().getTime(), id: thread.getId() });
    } catch {
      // Skip a thread that cannot be read instead of failing the page.
    }
  }
  dated.sort((a, b) =>
    b.last - a.last || (a.id < b.id ? -1 : a.id === b.id ? 0 : 1));
  const start = windowed ? pageStart : 0;
  const summaries = [];
  for (const entry of dated.slice(start, start + SEARCH_PAGE_SIZE)) {
    try {
      const summary = threadSummary(entry.thread);
      if (summary) summaries.push(summary);
    } catch {
      // Skip a thread that cannot be read instead of failing the page.
    }
  }
  return {
    ok: true,
    page: request.page,
    pageSize: SEARCH_PAGE_SIZE,
    hasMore:
      dated.length > start + SEARCH_PAGE_SIZE ||
      (threads || []).length === (windowed ? fetchCount : SEARCH_PAGE_SIZE),
    threads: summaries,
  };
}

function threadDetail(body, peek = false) {
  if (!validMessageId(body.threadId)) return { ok: false, error: 'invalid_thread' };
  let thread = null;
  try {
    thread = GmailApp.getThreadById(body.threadId);
  } catch {
    thread = null;
  }
  if (!thread) return { ok: false, error: 'not_found' };
  const markedRead = peek ? false : markReadQuietly(thread);
  const messages = [];
  for (const message of thread.getMessages()) {
    const plain = message.getPlainBody() || '';
    const truncated = plain.length > DETAIL_BODY_LIMIT;
    let attachments = [];
    try {
      attachments = (message.getAttachments({ includeInlineImages: false }) || [])
        .map(attachment => ({
          name: attachment.getName() || '',
          contentType: attachment.getContentType() || '',
          size: attachment.getSize(),
        }));
    } catch {
      attachments = [];
    }
    messages.push({
      id: message.getId(),
      subject: message.getSubject() || '',
      from: message.getFrom() || '',
      to: message.getTo() || '',
      cc: detailHeader(message, 'getCc'),
      replyTo: detailHeader(message, 'getReplyTo'),
      date: message.getDate().toISOString(),
      body: truncated ? plain.slice(0, DETAIL_BODY_LIMIT) : plain,
      truncated,
      isUnread: markedRead ? false : message.isUnread(),
      attachments,
    });
  }
  return {
    ok: true,
    thread: {
      id: thread.getId(),
      subject: thread.getFirstMessageSubject() || '',
      messages,
    },
  };
}

function runRead(body) {
  return body.action === 'search_threads' ? searchThreads(body) : threadDetail(body);
}

function runPeek(body) {
  return body.action === 'peek_thread' ? threadDetail(body, true) : messageDetail(body, true);
}

const BRIDGE_PREVIEW_ACTIONS = ['bridge_preview_send', 'bridge_preview_replies'];
const BRIDGE_ACTIONS = ['bridge_send', 'bridge_reply', 'bridge_replies'];
const BRIDGE_FIXTURE_DATE = '2026-11-28T12:00:00.000Z';
// Bridge requests may carry the caller's collected message ids, so
// they get a larger body budget than the interactive auth surface.
const BRIDGE_MAX_BODY_LENGTH = 200000;
const BRIDGE_THREAD_SEARCH_LIMIT = 20;
const BRIDGE_REPLY_BODY_LIMIT = 100000;
// Attachments cross as base64 inside the bridge response. The caps
// keep one response well under the UrlFetch size limit; the caller
// applies its own (larger) per-file limit again when saving.
const BRIDGE_ATTACHMENT_LIMIT = 4;
const BRIDGE_ATTACHMENT_MAX_BYTES = 5 * 1024 * 1024;
const BRIDGE_ATTACHMENT_TOTAL_LIMIT = 30 * 1024 * 1024;

function bridgeTokenOk(body) {
  const props = PropertiesService.getScriptProperties();
  const token = props.getProperty('API_TOKEN');
  const provided = body.token;
  return typeof token === 'string' && typeof provided === 'string' &&
    token.length >= 32 && token.length <= 512 && provided.length >= 32 && provided.length <= 512 &&
    equalSignature(sessionSignature('bridge-fixture/v1', token), sessionSignature('bridge-fixture/v1', provided));
}

function bridgeLocatorOk(body) {
  return typeof body.id === 'string' && /^[a-z\d-]{1,64}$/i.test(body.id) &&
    Number.isSafeInteger(body.round) && body.round >= 1 && body.round <= 1000;
}

function bridgeTagOf(id) {
  return '[ai-gas:' + id + ']';
}

function bridgePreview(body) {
  const denied = { ok: false };
  const props = PropertiesService.getScriptProperties();
  if (props.getProperty('BRIDGE_MODE') !== 'fixture') return denied;
  if (!bridgeTokenOk(body)) return denied;
  if (!bridgeLocatorOk(body)) {
    return { ok: false, error: 'invalid_request' };
  }
  // Stateless and deterministic. No Gmail, Drive, or Spreadsheet access.
  const locator = body.id + ':' + body.round;
  if (body.action === 'bridge_preview_send') {
    if (typeof body.message !== 'string' || !body.message.trim() || body.message.length > 4000) {
      return { ok: false, error: 'invalid_request' };
    }
    return { ok: true, mode: 'fixture', sent: false, ref: 'fixture-send:' + locator };
  }
  return { ok: true, mode: 'fixture', replies: [{
    id: 'fixture-reply:' + locator,
    subject: '[ai-gas:' + body.id + '] 架空の返信',
    receivedAt: BRIDGE_FIXTURE_DATE,
    message: 'これは連携確認用の架空データです。',
    attachments: [],
  }] };
}

// ------------------------------------------------------------- ai-gas bridge (live)

// The live counterpart of the fixture bridge: ai-gas hands its mail
// work to this project, which is the only one that touches Gmail.
// Every action needs the internal API token and BRIDGE_MODE=live;
// anything else fails closed. Mail content (subjects, addresses,
// bodies) is never logged or echoed back beyond the reply payloads
// the caller itself needs.

function bridgeLiveSend(body) {
  const draft = composeDraft(body);
  // The bridge only ever sends through GmailApp as the deploying
  // account. A ze.gs sender would silently go out from the wrong
  // address, so fail closed instead of ignoring the route.
  if (!draft || draft.route !== 'gmail') return { ok: false, error: 'invalid_request' };
  let thread = null;
  try {
    thread = GmailApp.sendEmail(draft.to, draft.subject, draft.message);
  } catch {
    // The send may or may not have happened; the caller must not retry blindly.
    return { ok: false, error: 'delivery_unconfirmed' };
  }
  const ref = thread && typeof thread.getId === 'function'
    ? 'live-send:' + thread.getId()
    : 'live-send:' + body.id + ':' + body.round;
  return { ok: true, mode: 'live', sent: true, ref };
}

function bridgeLiveReply(body) {
  const draft = composeDraft({ to: body.museEmail, subject: body.subject, message: body.message });
  if (!draft) return { ok: false, error: 'invalid_request' };
  const museEmail = draft.to;
  const tag = bridgeTagOf(body.id);
  const threads = GmailApp.search(tag, 0, BRIDGE_THREAD_SEARCH_LIMIT);
  if (!threads || threads.length === 0) return { ok: false, error: 'thread_not_found' };
  // Reply to Muse's newest message so the answer stays pinned to
  // Muse; a bare thread reply would go to the latest sender instead.
  let latest = null;
  let latestTime = -Infinity;
  threads.forEach((thread) => {
    thread.getMessages().forEach((msg) => {
      const from = msg.getFrom() || '';
      if (!from.includes(museEmail)) return;
      const time = msg.getDate() ? msg.getDate().getTime() : 0;
      if (time >= latestTime) {
        latest = msg;
        latestTime = time;
      }
    });
  });
  let via;
  try {
    if (latest) {
      latest.reply(draft.message);
      via = 'reply';
    } else {
      GmailApp.sendEmail(museEmail, draft.subject, draft.message);
      via = 'new';
    }
  } catch {
    return { ok: false, error: 'delivery_unconfirmed' };
  }
  // Archiving (read + out of the inbox) is best-effort: the answer
  // itself has already been sent at this point.
  try {
    GmailApp.search(tag, 0, BRIDGE_THREAD_SEARCH_LIMIT).forEach((thread) => {
      try {
        thread.markRead();
        thread.moveToArchive();
      } catch {
        // keep archiving the remaining threads
      }
    });
  } catch {
    // the send already succeeded
  }
  return { ok: true, mode: 'live', sent: true, via, ref: 'live-reply:' + body.id + ':' + body.round };
}

function bridgeLiveReplies(body) {
  const museEmail = typeof body.museEmail === 'string' ? body.museEmail.trim() : '';
  if (!composeDraft({ to: museEmail, subject: 'x', message: 'x' })) {
    return { ok: false, error: 'invalid_request' };
  }
  const seen = new Set();
  if (body.seen !== undefined) {
    if (!Array.isArray(body.seen) || body.seen.length > 300 ||
        body.seen.some((id) => typeof id !== 'string' || id.length > 64)) {
      return { ok: false, error: 'invalid_request' };
    }
    body.seen.forEach((id) => seen.add(id));
  }
  const threads = GmailApp.search(bridgeTagOf(body.id), 0, BRIDGE_THREAD_SEARCH_LIMIT);
  const replies = [];
  let attachmentBytes = 0;
  (threads || []).forEach((thread) => {
    thread.getMessages().forEach((msg) => {
      const from = msg.getFrom() || '';
      if (!from.includes(museEmail)) return;
      const msgId = msg.getId();
      if (!msgId || seen.has(msgId)) return;
      seen.add(msgId);
      const attachments = [];
      let candidates = [];
      try {
        candidates = msg.getAttachments() || [];
      } catch {
        candidates = [];
      }
      candidates.forEach((att) => {
        if (attachments.length >= BRIDGE_ATTACHMENT_LIMIT) return;
        try {
          const type = att.getContentType() || '';
          if (type.indexOf('image/') !== 0) return;
          if (att.getSize() > BRIDGE_ATTACHMENT_MAX_BYTES) return;
          const encoded = Utilities.base64Encode(att.getBytes());
          if (attachmentBytes + encoded.length > BRIDGE_ATTACHMENT_TOTAL_LIMIT) return;
          attachmentBytes += encoded.length;
          attachments.push({ name: att.getName() || '', contentType: type, dataBase64: encoded });
        } catch {
          // skip this attachment, keep the reply itself
        }
      });
      const plain = msg.getPlainBody() || '';
      replies.push({
        id: msgId,
        subject: msg.getSubject() || '',
        receivedAt: (msg.getDate() || new Date(0)).toISOString(),
        message: plain.length > BRIDGE_REPLY_BODY_LIMIT ? plain.slice(0, BRIDGE_REPLY_BODY_LIMIT) : plain,
        attachments,
      });
    });
  });
  return { ok: true, mode: 'live', replies };
}

function bridgeLive(body) {
  const denied = { ok: false };
  const props = PropertiesService.getScriptProperties();
  if (props.getProperty('BRIDGE_MODE') !== 'live') return denied;
  if (!bridgeTokenOk(body)) return denied;
  if (!bridgeLocatorOk(body)) return { ok: false, error: 'invalid_request' };
  try {
    if (body.action === 'bridge_send') return bridgeLiveSend(body);
    if (body.action === 'bridge_reply') return bridgeLiveReply(body);
    return bridgeLiveReplies(body);
  } catch {
    // No Gmail details (subjects, addresses, bodies) leave this boundary.
    return { ok: false, error: 'bridge_failed' };
  }
}

// ------------------------------------------------------- Login code lookup

// Narrow internal lookup for a caller on the home server that signs in
// to some service with an emailed temporary code: after triggering a
// login it can ask for the newest code mail. The caller supplies the
// exact recipient, sender, and subject to match, plus the fixed phrase
// the code follows in the mail body, so this endpoint knows nothing
// about any particular service. The response carries only the code
// and the mail's date, never the subject, sender, or body, and the
// lookup is read-only (no read-marking or archiving).
const LOGIN_CODE_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_CODE_THREAD_SEARCH_LIMIT = 5;
const LOGIN_CODE_BODY_LIMIT = 20000;

function loginCodeTokenOk(body) {
  const token = PropertiesService.getScriptProperties().getProperty('LOGIN_CODE_TOKEN');
  const provided = body.token;
  return typeof token === 'string' && typeof provided === 'string' &&
    token.length >= 32 && token.length <= 512 && provided.length >= 32 && provided.length <= 512 &&
    equalSignature(sessionSignature('login-code/v1', token), sessionSignature('login-code/v1', provided));
}

// The caller states when it triggered the login, so a code mail older
// than that can never be the answer. The window is short and the
// timestamp must not be in the future; anything else is rejected
// before Gmail is touched.
function loginCodeSince(value, now) {
  if (typeof value !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/.test(value)) return null;
  const since = Date.parse(value);
  return Number.isFinite(since) && since <= now && now - since <= LOGIN_CODE_WINDOW_MS
    ? since : null;
}

// Caller-supplied match criteria are validated strictly so they can
// be placed in the Gmail search query without changing its shape:
// addresses are plain addr-spec form, and the subject and code phrase
// are single-line text without quotes.
function loginCodeAddress(value) {
  if (typeof value !== 'string' || value.length > 254) return null;
  const address = value.trim().toLowerCase();
  return /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/.test(address) ? address : null;
}

function loginCodeText(value) {
  if (typeof value !== 'string' || value.length > 200) return null;
  const text = value.trim();
  return text && !/["\r\n]/.test(text) ? text : null;
}

function loginCodeCriteria(body) {
  const recipient = loginCodeAddress(body.recipient);
  const sender = loginCodeAddress(body.sender);
  const subject = loginCodeText(body.subject);
  const codePhrase = loginCodeText(body.codePhrase);
  return recipient && sender && subject && codePhrase
    ? { recipient, sender, subject, codePhrase } : null;
}

// The whole address must match, not just a prefix of it, so an
// address that merely starts with the expected one does not pass.
function loginCodeAddressOf(value) {
  const text = String(value ?? '').trim().toLowerCase();
  const angled = text.match(/<([^<>]+)>/);
  return angled ? angled[1].trim() : text;
}

function loginCodeSenderOk(from, sender) {
  return loginCodeAddressOf(from) === sender;
}

function loginCodeSubjectOk(subject, expected) {
  return String(subject ?? '').trim().toLowerCase() === expected.toLowerCase();
}

function loginCodeRecipientOk(message, recipient) {
  return [message.getTo(), message.getCc()].join(',')
    .split(',').some(part => loginCodeAddressOf(part) === recipient);
}

// The code sits on its own right after the caller-supplied fixed
// phrase. Nothing else in the mail is treated as a code, so a year,
// a date, or another number elsewhere cannot be picked up. The
// code's digit count varies by service, so accept 4-8 digits.
function extractLoginCode(body, codePhrase) {
  const text = String(body ?? '').slice(0, LOGIN_CODE_BODY_LIMIT)
    .replace(/[０-９]/g, digit => String('０１２３４５６７８９'.indexOf(digit)));
  const phrase = codePhrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = text.match(new RegExp(
    phrase + '(?:[ \\t]+(\\d{4,8})[ \\t]*(?=\\r?\\n|$)|[ \\t]*\\r?\\n(?:[ \\t]*\\r?\\n){0,2}[ \\t]*(\\d{4,8})[ \\t]*(?=\\r?\\n|$))', 'i'));
  return match ? (match[1] || match[2]) : null;
}

function loginCode(body, now) {
  if (!loginCodeTokenOk(body)) return { ok: false };
  const since = loginCodeSince(body.since, now);
  const criteria = loginCodeCriteria(body);
  if (since === null || !criteria) return { ok: false, error: 'invalid_request' };
  const query = 'to:' + criteria.recipient +
    ' from:' + criteria.sender +
    ' subject:"' + criteria.subject + '" newer_than:1d';
  let threads;
  try {
    threads = GmailApp.search(query, 0, LOGIN_CODE_THREAD_SEARCH_LIMIT);
  } catch {
    return { ok: false, error: 'search_failed' };
  }
  let best = null;
  for (const thread of threads || []) {
    let messages;
    try {
      messages = thread.getMessages();
    } catch {
      continue;
    }
    for (const message of messages || []) {
      try {
        const date = message.getDate();
        const time = date ? date.getTime() : NaN;
        if (!Number.isFinite(time) || time < since) continue;
        if (best && time <= best.time) continue;
        if (!loginCodeSenderOk(message.getFrom(), criteria.sender) ||
            !loginCodeRecipientOk(message, criteria.recipient) ||
            !loginCodeSubjectOk(message.getSubject(), criteria.subject)) continue;
        const code = extractLoginCode(message.getPlainBody(), criteria.codePhrase);
        if (code) best = { code, time };
      } catch {
        // Skip a message that cannot be read instead of failing the lookup.
      }
    }
  }
  return best
    ? { ok: true, code: best.code, received_at: new Date(best.time).toISOString() }
    : { ok: false, error: 'not_found' };
}


// ------------------------------------------------- iMessage/SMS ingest

// Narrow internal ingest for an iPhone Shortcuts automation: when a
// received iMessage/SMS matches the automation's keyword, the shortcut
// posts the sender and body here and this endpoint mails them to the
// account owner. The recipient and subject are fixed on this side, so
// the caller cannot turn the endpoint into a general mail sender. The
// dedicated token lives in plain text inside the shortcut, so it is
// separate from every other token and can be revoked on its own by
// changing the script property.
const IMESSAGE_SENDER_LIMIT = 200;
const IMESSAGE_BODY_LIMIT = 4000;
const IMESSAGE_DEDUP_TTL_SECONDS = 10 * 60;
const IMESSAGE_LABEL = 'iMessage';

function imessageTokenOk(body) {
  const token = PropertiesService.getScriptProperties().getProperty('IMESSAGE_TOKEN');
  const provided = body.token;
  return typeof token === 'string' && typeof provided === 'string' &&
    token.length >= 32 && token.length <= 512 && provided.length >= 32 && provided.length <= 512 &&
    equalSignature(sessionSignature('imessage/v1', token), sessionSignature('imessage/v1', provided));
}

// The recipient is fixed on this side, never caller-supplied. The
// anonymous web app cannot rely on Session.getEffectiveUser() for
// the owner's address (it comes back empty), so resolve it from
// script properties: an explicit IMESSAGE_RECIPIENT wins, then the
// account address when the runtime provides one, then the sole
// ALLOWED_EMAILS entry. With several allowlisted addresses and no
// explicit recipient there is no safe guess, so fail closed.
function imessageRecipient() {
  const properties = PropertiesService.getScriptProperties();
  const configured = properties.getProperty('IMESSAGE_RECIPIENT');
  if (typeof configured === 'string' && configured.trim() !== '') {
    return normalizedEmail(configured);
  }
  const account = normalizedEmail(accountEmail());
  if (account) return account;
  return soleAllowedEmail();
}

// The sender is a display string from the phone, not an address. It is
// flattened to one line so it can sit in the subject safely.
function imessageSender(value) {
  if (typeof value !== 'string' || value.length > IMESSAGE_SENDER_LIMIT) return null;
  const sender = value.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim();
  return sender ? sender : null;
}

function imessageBody(value) {
  if (typeof value !== 'string' || value.length > IMESSAGE_BODY_LIMIT ||
      /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value)) return null;
  const body = value.trim();
  return body ? body : null;
}

// Optional, because the shortcut may not format a date. When present
// it must be ISO 8601 with a timezone; the mail shows it normalized.
function imessageReceivedAt(value, now) {
  if (value === undefined || value === null || value === '') return now;
  if (typeof value !== 'string' || value.length > 64 ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/.test(value)) return null;
  const receivedAt = Date.parse(value);
  return Number.isFinite(receivedAt) ? receivedAt : null;
}

function imessageDedupKey(sender, body) {
  const digest = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256, sender + '\n' + body, Utilities.Charset.UTF_8);
  return 'gmail-gas/imessage/v1:' +
    digest.map(byte => ('0' + (byte & 0xff).toString(16)).slice(-2)).join('');
}

// Keep the ingested mail out of the inbox: label it, mark it read,
// and archive it. The thread comes from the sent message object:
// GmailApp.sendEmail returns the GmailApp service for chaining, not
// the sent thread, so the ingest sends through a draft instead
// (GmailDraft.send returns the GmailMessage). Organizing is
// best-effort; the ingest itself has already succeeded, so a
// failure here only shows up as organized:false in the response.
function imessageOrganize(thread) {
  if (!thread) return false;
  let organized = true;
  try {
    const label = GmailApp.getUserLabelByName(IMESSAGE_LABEL) ||
      GmailApp.createLabel(IMESSAGE_LABEL);
    label.addToThread(thread);
  } catch {
    organized = false;
  }
  try {
    thread.markRead();
  } catch {
    organized = false;
  }
  try {
    thread.moveToArchive();
  } catch {
    organized = false;
  }
  return organized;
}

function imessageIngest(body, now) {
  if (!imessageTokenOk(body)) return { ok: false };
  const sender = imessageSender(body.sender);
  const message = imessageBody(body.body);
  const receivedAt = imessageReceivedAt(body.receivedAt, now);
  if (!sender || !message || receivedAt === null) return { ok: false, error: 'invalid_request' };
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(1500)) return { ok: false, error: 'busy' };
  try {
    const recipient = imessageRecipient();
    if (!recipient) return { ok: false, error: 'recipient_unavailable' };
    // Several automations can match the same message; only the first
    // one mails it. The key is stored after a successful send, so a
    // failed send can still be retried.
    const cache = CacheService.getScriptCache();
    const dedupKey = imessageDedupKey(sender, message);
    if (cache.get(dedupKey) !== null) return { ok: true, duplicate: true };
    const preview = message.replace(/\s+/g, ' ').trim().slice(0, 40);
    const subject = '[iMessage] ' + sender + ': ' + preview;
    const text = '差出人: ' + sender + '\n' +
      '受信時刻: ' + new Date(receivedAt).toISOString() + '\n\n' + message + '\n';
    let draft;
    let sent;
    try {
      draft = GmailApp.createDraft(recipient, subject, text);
      sent = draft.send();
    } catch {
      // Do not leave the unsent draft behind; a retry mails afresh.
      try { if (draft) draft.deleteDraft(); } catch { /* already gone */ }
      return { ok: false, error: 'send_failed' };
    }
    cache.put(dedupKey, '1', IMESSAGE_DEDUP_TTL_SECONDS);
    let thread = null;
    try { thread = sent.getThread(); } catch { thread = null; }
    return { ok: true, organized: imessageOrganize(thread) };
  } finally {
    lock.releaseLock();
  }
}

// Share link sign-in, in the same shape as the other apps'
// temporary share links: the token travels in the link's #share=
// fragment and reaches this backend as the share_token field. A
// signed-in user issues a link that stays valid for one month
// (the session TTL); only the SHA-256 hash of the token is
// stored, in the script properties together with the issuer's
// identity and the expiry. Reissuing replaces the stored hash,
// which revokes the previous link. validate_share exchanges a
// valid token for a normal session for the issuer's identity;
// the session validation afterwards re-checks the allowlist.
function shareTokenHash(token) {
  const digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, token, Utilities.Charset.UTF_8);
  return digest.map(byte => ('0' + (byte & 0xff).toString(16)).slice(-2)).join('');
}

function issueShareLink(session, now) {
  const token = (Utilities.getUuid() + Utilities.getUuid()).replace(/-/g, '');
  const expiresAt = now + SESSION_TTL_MS;
  PropertiesService.getScriptProperties().setProperties({
    SHARE_TOKEN_HASH: shareTokenHash(token),
    SHARE_EXPIRES_AT: String(expiresAt),
    SHARE_EMAIL: session.email,
    SHARE_SUB: session.sub,
  });
  return { ok: true, token, expiresAt: new Date(expiresAt).toISOString() };
}

function validateShareIdentity(token, now) {
  if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) return null;
  const properties = PropertiesService.getScriptProperties();
  const hash = properties.getProperty('SHARE_TOKEN_HASH');
  const expiresAt = Number(properties.getProperty('SHARE_EXPIRES_AT'));
  const email = properties.getProperty('SHARE_EMAIL');
  const sub = properties.getProperty('SHARE_SUB');
  if (!hash || !email || !sub || !Number.isSafeInteger(expiresAt) || expiresAt <= now) return null;
  if (!equalSignature(hash, shareTokenHash(token))) return null;
  return { email, sub, share: true };
}

function doPost(event) {
  try {
    const text = event?.postData?.contents;
    const mime = event?.postData?.type?.split(';')[0].trim().toLowerCase();
    if (typeof text !== 'string' || text.length > BRIDGE_MAX_BODY_LENGTH ||
        !['text/plain', 'application/json'].includes(mime)) return authOutput({ ok: false });

    const body = JSON.parse(text);
    if (BRIDGE_PREVIEW_ACTIONS.includes(body?.action)) return authOutput(bridgePreview(body));
    if (BRIDGE_ACTIONS.includes(body?.action)) return authOutput(bridgeLive(body));
    if (body?.action === 'ze_report') return authOutput(zeReport(body));
    const composeAction = ['prepare_compose', 'confirm_compose', 'prepare_reply', 'confirm_reply']
      .includes(body?.action);
    if (text.length > (composeAction ? MAX_COMPOSE_BODY_LENGTH : MAX_AUTH_BODY_LENGTH)) {
      return authOutput({ ok: false });
    }
    if (body?.action === 'login_code') {
      return authOutput(loginCode(body, Date.now()));
    }
    if (body?.action === 'imessage_ingest') {
      return authOutput(imessageIngest(body, Date.now()));
    }
    if (!['exchange_session', 'validate_session', 'compose_status', 'prepare_compose', 'confirm_compose', 'send_status', 'urlfetch_stats', ...READ_ACTIONS, ...DETAIL_ACTIONS, ...PEEK_ACTIONS, ...SHARE_ACTIONS].includes(body?.action)) {
      return authOutput({ ok: false });
    }
    if (body.action === 'urlfetch_stats' && urlFetchStatsTokenOk(body)) {
      return authOutput({ ok: true, counts: urlFetchStats_() });
    }
    const settings = authSettings();
    if (!settings) return authOutput({ ok: false });

    const now = Date.now();
    if (body.action === 'exchange_session') {
      const identity = verifyGoogleIdentity(body.idToken, settings, now);
      if (identity) return authOutput({ ok: true, ...issueSession(identity, settings.secret, now) });
    } else if (body.action === 'validate_share') {
      const identity = validateShareIdentity(body.share_token, now);
      if (identity) return authOutput({ ok: true, ...issueSession(identity, settings.secret, now) });
    } else {
      const session = validateSession(body.sessionToken, settings, now);
      // Owner-only: a session exchanged from a share link does not
      // qualify, even though it carries the owner's identity.
      if (session && !session.share && body.action === 'urlfetch_stats') {
        return authOutput({ ok: true, counts: urlFetchStats_() });
      }
      if (session && body.action === 'validate_session') {
        return authOutput({ ok: true, expiresAt: session.expiresAt });
      }
      if (session && body.action === 'issue_share_link') {
        return authOutput(issueShareLink(session, now));
      }
      if (session && body.action === 'send_status') {
        return authOutput(sendStatus(body));
      }
      if (session) return authOutput(PEEK_ACTIONS.includes(body.action)
        ? runPeek(body)
        : READ_ACTIONS.includes(body.action)
        ? runRead(body)
        : DETAIL_ACTIONS.includes(body.action)
          ? runReply(body, session, settings, now)
          : runCompose(body, session, settings, now));
    }
  } catch {
    // Do not log credentials, token payloads, or upstream response details.
  } finally {
    flushUrlFetchCountAtExit_();
  }
  return authOutput({ ok: false });
}
