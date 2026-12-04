const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const GOOGLE_JWKS_CACHE_KEY = 'gmail-gas/google-jwks/v1';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_ID_TOKEN_LENGTH = 8192;
const MAX_AUTH_BODY_LENGTH = 12000;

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

function getGoogleKeys() {
  const cache = CacheService.getScriptCache();
  const cached = cache.get(GOOGLE_JWKS_CACHE_KEY);
  if (cached !== null) return JSON.parse(cached);
  const response = UrlFetchApp.fetch(GOOGLE_JWKS_URL, {
    muteHttpExceptions: true,
    followRedirects: false,
  });
  if (response.getResponseCode() !== 200) throw new Error('JWKS unavailable');
  const body = response.getContentText();
  const { keys } = JSON.parse(body);
  if (!Array.isArray(keys) || keys.length === 0) throw new Error('Invalid JWKS');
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
  const key = getGoogleKeys().keys.find(jwk => jwk.kid === header.kid &&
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
  const { email, sub, iat, exp } = jwtJson(payload);
  if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp) ||
      iat > now || exp <= now || exp - iat !== SESSION_TTL_MS ||
      normalizedEmail(email) !== email || !isAllowedEmail(email, settings.allowlist) ||
      typeof sub !== 'string') return null;
  return { email, sub, expiresAt: new Date(exp).toISOString() };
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

function doGet(event) {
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

function composeDraft(body) {
  if (typeof body.to !== 'string' || typeof body.subject !== 'string' ||
      typeof body.message !== 'string') return null;
  const to = body.to.trim();
  const subject = body.subject.trim();
  const message = body.message;
  const address = /^([A-Z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Z0-9!#$%&'*+/=?^_`{|}~-]+)*)@([A-Z0-9](?:[A-Z0-9-]*[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]*[A-Z0-9])?)+)$/i.exec(to);
  if (!address || address[1].length > 64 || to.length > 254 ||
      address[2].split('.').some(part => part.length > 63) ||
      !subject || subject.length > 160 || /[\x00-\x1f\x7f]/.test(body.subject) ||
      !message.trim() || message.length > 4000 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(message)) return null;
  return { to, subject, message };
}

function composeSignature(mode, deadline, sessionToken, draft, secret) {
  const data = JSON.stringify([mode, deadline, sessionToken, draft.to, draft.subject, draft.message]);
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

function dispatchCompose(draft, proof, settings, config, deadline) {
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
        const [previousProof, , timestamp, , , , state] = sheet.getRange(match.getRow(), 1, 1, SEND_LOG_COLUMNS.length).getValues()[0];
        // A prior ambiguous attempt is never silently retried, even with a new proof.
        if (state !== 'sent') return unknown;
        if (previousProof === proof || now - new Date(timestamp).getTime() < SEND_DUPLICATE_WINDOW_MS) {
          return { ok: true, mode: 'send', sent: true, duplicate: true };
        }
      }
    }
    const row = last + 1;
    sheet.appendRow([proof, fingerprint, new Date(now), 'compose', textCell(draft.to), textCell(draft.subject), 'pending']);
    // Reserve durably before calling Gmail; a crash leaves a conservative refusal.
    SpreadsheetApp.flush();
    let state = 'sent';
    try {
      GmailApp.sendEmail(draft.to, draft.subject, draft.message);
    } catch {
      state = 'unknown';
    }
    try {
      if (sheet.getRange(row, 1).getValues()[0]?.[0] !== proof) return unknown;
      sheet.getRange(row, SEND_LOG_COLUMNS.length).setValue(state);
      SpreadsheetApp.flush();
    } catch {
      return unknown;
    }
    return state === 'sent' ? { ok: true, mode: 'send', sent: true } : unknown;
  } finally {
    lock.releaseLock();
  }
}

function runCompose(body, session, settings, now) {
  const config = composeMode();
  if (!config) return { ok: false };
  const { mode } = config;
  if (body.action === 'compose_status') return { ok: true, mode };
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
const SHARE_ACTIONS = ['validate_share', 'issue_share_link'];
const SEARCH_PAGE_SIZE = 25;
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

// Read-only detail for the /gmail/ detail screen. Reading never marks
// the message read or changes any mailbox state.
function messageDetail(body) {
  if (!validMessageId(body.messageId)) return { ok: false, error: 'invalid_message' };
  const message = loadMessage(body.messageId);
  if (!message) return { ok: false, error: 'not_found' };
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
      date: message.getDate().toISOString(),
      body: truncated ? plain.slice(0, DETAIL_BODY_LIMIT) : plain,
      truncated,
      isUnread: message.isUnread(),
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
  if (!message.trim() || message.length > 4000 ||
      /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(message)) return null;
  return { messageId: body.messageId, message };
}

// The proof binds the reply to the message it answers: the recipient
// and subject are re-derived from that message on the server at both
// prepare and confirm time, never taken from the client.
function replySignature(mode, deadline, sessionToken, draft, target, secret) {
  const data = JSON.stringify([mode, deadline, sessionToken, draft.messageId, target.to, target.subject, draft.message]);
  const mac = Utilities.computeHmacSha256Signature('gmail-gas/reply/v1:' + data, secret);
  return Utilities.base64EncodeWebSafe(mac).replace(/=+$/, '');
}

function dispatchReply(draft, target, proof, settings, config, deadline) {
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
        const [previousProof, , timestamp, , , , state] = sheet.getRange(match.getRow(), 1, 1, SEND_LOG_COLUMNS.length).getValues()[0];
        // A prior ambiguous attempt is never silently retried, even with a new proof.
        if (state !== 'sent') return unknown;
        if (previousProof === proof || now - new Date(timestamp).getTime() < SEND_DUPLICATE_WINDOW_MS) {
          return { ok: true, mode: 'send', sent: true, duplicate: true };
        }
      }
    }
    const row = last + 1;
    sheet.appendRow([proof, fingerprint, new Date(now), 'reply', textCell(target.to), textCell(target.subject), 'pending']);
    // Reserve durably before calling Gmail; a crash leaves a conservative refusal.
    SpreadsheetApp.flush();
    let state = 'sent';
    try {
      target.message.reply(draft.message);
    } catch {
      state = 'unknown';
    }
    try {
      if (sheet.getRange(row, 1).getValues()[0]?.[0] !== proof) return unknown;
      sheet.getRange(row, SEND_LOG_COLUMNS.length).setValue(state);
      SpreadsheetApp.flush();
    } catch {
      return unknown;
    }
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
  if (body.action === 'prepare_reply') {
    const deadline = Math.min(now + COMPOSE_CONFIRM_WINDOW_MS, Date.parse(session.expiresAt));
    const mac = replySignature(mode, deadline, body.sessionToken, draft, target, settings.secret);
    return {
      ok: true, mode,
      preview: { to: target.to, subject: target.subject, message: draft.message },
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

// ------------------------------------------------------------- search & thread (read-only)

// The search scope defaults to all mail (the owner decided this on
// 2026-12-04): a typed query is passed to Gmail exactly as written,
// with no implicit inbox restriction, and an empty query searches
// anywhere except spam and trash, mirroring Gmail's "All Mail".
// Reading never marks messages read or changes any mailbox state,
// the same rule as message_detail and the RSS feed.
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

function searchThreads(body) {
  const request = searchRequest(body);
  if (!request) return { ok: false, error: 'invalid_query' };
  let threads;
  try {
    threads = GmailApp.search(request.query, request.page * SEARCH_PAGE_SIZE, SEARCH_PAGE_SIZE);
  } catch {
    return { ok: false, error: 'search_failed' };
  }
  const summaries = [];
  for (const thread of threads || []) {
    try {
      const summary = threadSummary(thread);
      if (summary) summaries.push(summary);
    } catch {
      // Skip a thread that cannot be read instead of failing the page.
    }
  }
  return {
    ok: true,
    page: request.page,
    pageSize: SEARCH_PAGE_SIZE,
    hasMore: (threads || []).length === SEARCH_PAGE_SIZE,
    threads: summaries,
  };
}

function threadDetail(body) {
  if (!validMessageId(body.threadId)) return { ok: false, error: 'invalid_thread' };
  let thread = null;
  try {
    thread = GmailApp.getThreadById(body.threadId);
  } catch {
    thread = null;
  }
  if (!thread) return { ok: false, error: 'not_found' };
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
      date: message.getDate().toISOString(),
      body: truncated ? plain.slice(0, DETAIL_BODY_LIMIT) : plain,
      truncated,
      isUnread: message.isUnread(),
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
  if (!draft) return { ok: false, error: 'invalid_request' };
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
  return { email, sub };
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
    if (text.length > MAX_AUTH_BODY_LENGTH) return authOutput({ ok: false });
    if (!['exchange_session', 'validate_session', 'compose_status', 'prepare_compose', 'confirm_compose', ...READ_ACTIONS, ...DETAIL_ACTIONS, ...SHARE_ACTIONS].includes(body?.action)) {
      return authOutput({ ok: false });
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
      if (session && body.action === 'validate_session') {
        return authOutput({ ok: true, expiresAt: session.expiresAt });
      }
      if (session && body.action === 'issue_share_link') {
        return authOutput(issueShareLink(session, now));
      }
      if (session) return authOutput(READ_ACTIONS.includes(body.action)
        ? runRead(body)
        : DETAIL_ACTIONS.includes(body.action)
          ? runReply(body, session, settings, now)
          : runCompose(body, session, settings, now));
    }
  } catch {
    // Do not log credentials, token payloads, or upstream response details.
  }
  return authOutput({ ok: false });
}
