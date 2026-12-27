import { describe, expect, it, vi } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, copyFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createContext, runInContext } from 'node:vm';
import { createHash, createHmac, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { build } from '../build.js';

const now = 1795900000000;
const ttl = 30 * 24 * 60 * 60 * 1000;
const client = 'test-client';
const gmail = 'owner-fixture@gmail.com';
const work = 'owner@example.org';
const secret = 'fixture-only-secret-not-for-deployment-14';
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'fixture-key', use: 'sig', alg: 'RS256' };
const enc = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const gst = () => ({
  aud: client, iss: 'https://accounts.google.com', sub: 'fixture-sub', email: gmail,
  email_verified: true, iat: now / 1000 - 60, exp: now / 1000 + 60,
});

function idToken(overrides, header = {}) {
  const payload = enc({ alg: 'RS256', kid: jwk.kid, ...header }) + '.' + enc({ ...gst(), ...overrides });
  return payload + '.' + sign('RSA-SHA256', Buffer.from(payload), privateKey).toString('base64url');
}

const dir = mkdtempSync(join(tmpdir(), 'gmail-auth-'));
let artifacts;
try {
  mkdirSync(join(dir, 'src'));
  copyFileSync('src/Code.js', join(dir, 'src', 'Code.js'));
  copyFileSync('appsscript.json', join(dir, 'appsscript.json'));
  build({ rootDir: dir });
  artifacts = ['GoogleJwt.gs', 'Code.gs'].map(file => readFileSync(join(dir, 'dist', file), 'utf8'));
} finally {
  rmSync(dir, { recursive: true, force: true });
}

function fixture(extra = {}, hmacLead) {
  let time = now;
  const properties = { GOOGLE_CLIENT_ID: client, ALLOWED_EMAILS: gmail + ', ' + work, SESSION_SECRET: secret };
  const fetch = vi.fn(() => ({
    getResponseCode: () => 200,
    getContentText: () => JSON.stringify({ keys: [jwk] }),
    getHeaders: () => ({ 'Cache-Control': 'public, max-age=1000' }),
  }));
  const cache = new Map();
  const context = createContext({
    ...extra,
    Date: class extends Date { static now() { return time; } },
    PropertiesService: { getScriptProperties: () => ({
      getProperty: key => properties[key] ?? null,
      setProperty: (key, value) => { properties[key] = String(value); },
      setProperties: values => { for (const [key, value] of Object.entries(values)) properties[key] = String(value); },
    }) },
    CacheService: { getScriptCache: () => ({ get: key => cache.get(key) ?? null, put: (key, value) => cache.set(key, value) }) },
    UrlFetchApp: { fetch, fetchAll: requests => requests.map(request => fetch(request.url, request)) },
    ContentService: {
      MimeType: { JSON: 'JSON', RSS: 'RSS' },
      createTextOutput: text => ({ setMimeType: mime => mime === 'JSON' ? JSON.parse(text) : { mime, text } }),
    },
    Utilities: {
      Charset: { UTF_8: 'UTF-8' },
      newBlob: bytes => ({ getDataAsString: () => Buffer.from(bytes).toString('utf8') }),
      base64DecodeWebSafe: value => Array.from(Buffer.from(value, 'base64url')),
      base64EncodeWebSafe: value => Buffer.from(value).toString('base64url'),
      base64Encode: value => Buffer.from(value).toString('base64'),
      computeHmacSha256Signature: (value, key) => {
        const bytes = [...createHmac('sha256', key).update(value).digest()];
        if (hmacLead !== undefined && /^gmail-gas\/(?:compose|reply)\/v\d+:\["send",/.test(value)) {
          bytes[0] = hmacLead;
        }
        return bytes;
      },
      DigestAlgorithm: { SHA_256: 'SHA_256' },
      computeDigest: (algorithm, value) => [...createHash('sha256').update(String(value)).digest()],
      getUuid: randomUUID,
    },
  });
  for (const code of artifacts) runInContext(code, context);
  const post = (body, type = 'text/plain;charset=UTF-8') => context.doPost({
    postData: { type, contents: typeof body === 'string' ? body : JSON.stringify(body) },
  });
  return {
    properties, fetch, post, get: context.doGet, rss: context.rssSnapshot, at: value => { time = value; },
    login: idToken => post({ action: 'exchange_session', idToken }),
    validate: sessionToken => post({ action: 'validate_session', sessionToken }),
  };
}

const denied = { ok: false };

describe('built Apps Script auth', () => {
  it('accepts signed Gmail and Workspace identities, fetching the JWKS once for the unknown kid and caching it to the property', () => {
    const app = fixture();
    for (const overrides of [{}, { email: work.toUpperCase(), hd: 'example.org' }]) {
      const result = app.login(idToken(overrides));
      expect(result).toMatchObject({ ok: true, expiresAt: new Date(now + ttl).toISOString() });
      expect(app.validate(result.sessionToken)).toEqual({ ok: true, expiresAt: result.expiresAt });
    }
    expect(app.fetch).toHaveBeenCalledTimes(1);
    expect(app.fetch).toHaveBeenCalledWith('https://www.googleapis.com/oauth2/v3/certs', {
      muteHttpExceptions: true, followRedirects: false,
    });
    expect(JSON.parse(app.properties.GOOGLE_JWKS_JSON)).toEqual({ keys: [jwk] });
  });

  it('signs in with a known kid from GOOGLE_JWKS_JSON without any UrlFetch', () => {
    const app = fixture();
    app.properties.GOOGLE_JWKS_JSON = JSON.stringify({ keys: [jwk] });
    app.fetch.mockImplementation(() => { throw new Error('UrlFetch must not be called'); });
    expect(app.login(idToken({})).ok).toBe(true);
    expect(app.fetch).not.toHaveBeenCalled();
  });

  it('uses the embedded JWKS snapshot before fetching (known embedded kid)', () => {
    const app = fixture();
    app.fetch.mockImplementation(() => { throw new Error('UrlFetch must not be called'); });
    // Signed by the fixture key, so verification fails, but the
    // embedded snapshot supplies the key without any UrlFetch.
    const token = idToken({}, { kid: '943a3a5d7d919625a454e489b75c29adab57acba' });
    expect(app.login(token)).toEqual(denied);
    expect(app.fetch).not.toHaveBeenCalled();
  });

  it('fails closed for an unknown kid when the JWKS fetch fails or is invalid', () => {
    const unavailable = fixture();
    unavailable.properties.GOOGLE_JWKS_JSON = 'not json';
    unavailable.fetch.mockImplementation(() => ({
      getResponseCode: () => 503,
      getContentText: () => '{}',
      getHeaders: () => ({}),
    }));
    expect(unavailable.login(idToken({}))).toEqual(denied);
    const invalid = fixture();
    invalid.fetch.mockImplementation(() => ({
      getResponseCode: () => 200,
      getContentText: () => 'not json',
      getHeaders: () => ({}),
    }));
    expect(invalid.login(idToken({}))).toEqual(denied);
  });

  it.each([
    { email: 'other-fixture@gmail.com' }, { email: work }, { email: work, hd: 'other.example' },
    { aud: 'wrong-client' }, { azp: 'wrong-client' }, { email_verified: false }, { iss: 'invalid' },
    { exp: now / 1000 }, { iat: now / 1000 + 61 }, { nbf: now / 1000 + 3600 }, { sub: '' },
  ])('rejects ineligible claims before fetching keys: %j', overrides => {
    const app = fixture();
    expect(app.login(idToken(overrides))).toEqual(denied);
    expect(app.fetch).not.toHaveBeenCalled();
  });

  it('rejects a bad signature, unknown key, unsupported algorithm, and a failed key fetch', () => {
    const app = fixture();
    const token = idToken({});
    const [head, body, signature] = token.split('.');
    expect(app.login([head, body, (signature[0] === 'a' ? 'b' : 'a') + signature.slice(1)].join('.'))).toEqual(denied);
    expect(app.login(idToken({}, { kid: 'unknown' }))).toEqual(denied);
    expect(app.login(idToken({}, { alg: 'HS256' }))).toEqual(denied);
    const unavailable = fixture();
    unavailable.fetch.mockImplementation(() => { throw new Error('offline'); });
    expect(unavailable.login(token)).toEqual(denied);
  });

  it('revokes sessions at expiry, on allowlist removal, or on secret rotation', () => {
    const app = fixture();
    const { sessionToken } = app.login(idToken({}));
    expect(app.validate(sessionToken + 'a')).toEqual(denied);
    app.at(now + ttl - 1);
    expect(app.validate(sessionToken).ok).toBe(true);
    app.at(now + ttl);
    expect(app.validate(sessionToken)).toEqual(denied);
    app.at(now);
    app.properties.ALLOWED_EMAILS = work;
    expect(app.validate(sessionToken)).toEqual(denied);
    app.properties.ALLOWED_EMAILS = gmail;
    app.properties.SESSION_SECRET += '-rotated';
    expect(app.validate(sessionToken)).toEqual(denied);
  });

  it.each(['GOOGLE_CLIENT_ID', 'ALLOWED_EMAILS', 'SESSION_SECRET'])('fails closed without %s', key => {
    const app = fixture();
    delete app.properties[key];
    expect(app.login(idToken({}))).toEqual(denied);
    expect(app.fetch).not.toHaveBeenCalled();
  });

  it('returns no private data for anonymous GETs, malformed bodies, or unavailable routes', () => {
    const app = fixture();
    expect(app.get({ parameter: { o: 'rss' } })).toEqual(denied);
    expect(app.post('{broken')).toEqual(denied);
    expect(app.post({ action: 'send', to: work })).toEqual(denied);
    expect(app.post({ action: 'exchange_session', idToken: idToken({}) }, 'application/x-www-form-urlencoded')).toEqual(denied);
    expect(app.fetch).not.toHaveBeenCalled();
  });
});

describe('synthetic Gmail RSS preview', () => {
  const rssToken = 'fixture-rss-token-not-a-deployment-token-001';
  const request = token => ({ parameters: { o: ['rss'], token: [token] } });

  it('keeps the private RSS endpoint closed by default', () => {
    const app = fixture();
    app.properties.RSS_TOKEN = rssToken;
    expect(app.get(request(rssToken))).toEqual(denied);
  });

  it('does not accept missing, wrong or duplicated RSS parameters, or a web session in the URL', () => {
    const app = fixture();
    app.properties.RSS_MODE = 'fixture';
    const { sessionToken } = app.login(idToken({}));
    expect(app.get(request(rssToken))).toEqual(denied);
    app.properties.RSS_TOKEN = rssToken;
    expect(app.get(request(sessionToken))).toEqual(denied);
    expect(app.get(request('x'.repeat(50)))).toEqual(denied);
    expect(app.get({ parameters: { o: ['rss'], token: [rssToken, rssToken] } })).toEqual(denied);
    expect(app.get({ parameters: { o: ['rss', 'rss'], token: [rssToken] } })).toEqual(denied);
  });

  it('only supplies fixtures to the appropriate credential with deterministic GUIDs', () => {
    const app = fixture();
    app.properties.RSS_MODE = 'fixture';
    app.properties.RSS_TOKEN = rssToken;
    expect(app.post({ action: 'read_rss_preview', token: rssToken })).toEqual(denied);
    const first = app.get(request(rssToken));
    const second = app.get(request(rssToken));
    expect(first.mime).toBe('RSS');
    expect(second).toEqual(first);
    expect(first.text.match(/<guid isPermaLink="false">gmail:preview-[12]<\/guid>/g)).toHaveLength(2);
    expect(first.text).not.toContain(rssToken);
    const { sessionToken } = app.login(idToken({}));
    expect(app.post({ action: 'read_rss_preview', sessionToken })).toEqual(denied);
  });

  it('deduplicates, escapes HTML and XML, bounds entries, and keeps newest-first order', () => {
    const app = fixture();
    const messages = Array.from({ length: 28 }, (_, index) => ({
      id: 'message-' + index,
      date: new Date(now + index * 60_000).toISOString(),
      from: 'Test <a@example.test>',
      subject: 'Subject & song',
      body: '<img src=x>' + '📨'.repeat(550),
    }));
    const xml = app.rss([messages[20], ...messages, null]);
    const ids = [...xml.matchAll(/<guid isPermaLink="false">gmail:([^<]+)<\/guid>/g)].map(m => m[1]);
    expect(ids).toEqual(messages.slice(8).reverse().map(m => m.id));
    const links = [...xml.matchAll(/<link>https:\/\/freddiefujiwara\.com\/gmail\/m\/([^<]+)<\/link>/g)].map(m => m[1]);
    expect(links).toEqual(ids);
    expect(xml).toContain('&amp;lt;img');
    expect(xml).not.toContain('<img');
    expect(xml).toContain('📨…</description>');
  });
});

describe('live Gmail RSS (explicit opt-in)', () => {
  const rssToken = 'fixture-rss-token-not-a-deployment-token-001';
  const request = token => ({ parameters: { o: ['rss'], token: [token] } });
  const fakeMessage = (id, date, body = '本文 ' + id) => ({
    getId: () => id, getSubject: () => '件名 ' + id, getFrom: () => 'Sender <s@example.test>',
    getDate: () => new Date(date), getPlainBody: () => body,
  });
  const fakeThread = (...messages) => ({ getMessages: () => messages });
  function liveApp(threads) {
    const search = vi.fn(() => threads);
    const app = fixture({ GmailApp: { search } });
    app.properties.RSS_MODE = 'live';
    app.properties.RSS_TOKEN = rssToken;
    return { app, search };
  }

  it('stays closed without the RSS token and never searches Gmail', () => {
    const { app, search } = liveApp([fakeThread(fakeMessage('abc123', '2026-11-28T12:00:00Z'))]);
    expect(app.get(request('x'.repeat(50)))).toEqual(denied);
    expect(app.get({ parameters: { o: ['rss'] } })).toEqual(denied);
    expect(search).not.toHaveBeenCalled();
  });

  it('serves the newest message per thread with stable GUIDs, unread-only by default', () => {
    const older = fakeMessage('aaa111', '2026-11-28T10:00:00Z');
    const newer = fakeMessage('bbb222', '2026-11-28T12:00:00Z');
    const other = fakeMessage('ccc333', '2026-11-28T11:00:00Z');
    const { app, search } = liveApp([fakeThread(older, newer), fakeThread(other)]);
    const first = app.get(request(rssToken));
    expect(search).toHaveBeenCalledExactlyOnceWith('in:inbox is:unread', 0, 20);
    expect(first.mime).toBe('RSS');
    const ids = [...first.text.matchAll(/<guid isPermaLink="false">gmail:([^<]+)<\/guid>/g)].map(m => m[1]);
    expect(ids).toEqual(['bbb222', 'ccc333']);
    expect(app.get(request(rssToken))).toEqual(first);
    expect(first.text).not.toContain(rssToken);
  });

  it('widens the scope only when RSS_SCOPE=inbox is configured', () => {
    const { app, search } = liveApp([fakeThread(fakeMessage('abc123', '2026-11-28T12:00:00Z'))]);
    app.properties.RSS_SCOPE = 'inbox';
    expect(app.get(request(rssToken)).mime).toBe('RSS');
    expect(search).toHaveBeenCalledExactlyOnceWith('in:inbox', 0, 20);
  });

  it('bounds bodies to an excerpt by default and honors RSS_BODY=full up to the fetch cap', () => {
    const long = 'あ'.repeat(4500);
    const { app } = liveApp([fakeThread(fakeMessage('abc123', '2026-11-28T12:00:00Z', long))]);
    expect(app.get(request(rssToken)).text).toContain('あ'.repeat(500) + '…</description>');
    app.properties.RSS_BODY = 'full';
    const full = app.get(request(rssToken)).text;
    expect(full).toContain('あ'.repeat(4000) + '</description>');
    expect(full).not.toContain('あ'.repeat(4001));
  });

  it('skips a message that cannot be read and fails closed when Gmail is unavailable', () => {
    const broken = { getMessages: () => [{ getId: () => { throw new Error('unreadable'); } }] };
    const good = fakeThread(fakeMessage('abc123', '2026-11-28T12:00:00Z'));
    const { app } = liveApp([broken, good]);
    const feed = app.get(request(rssToken));
    expect(feed.mime).toBe('RSS');
    expect(feed.text).toContain('gmail:abc123');
    const unavailable = fixture();
    unavailable.properties.RSS_MODE = 'live';
    unavailable.properties.RSS_TOKEN = rssToken;
    expect(unavailable.get(request(rssToken))).toEqual(denied);
  });

  it('fixture mode never touches Gmail even when it is available', () => {
    const search = vi.fn(() => { throw new Error('must not be called'); });
    const app = fixture({ GmailApp: { search } });
    app.properties.RSS_MODE = 'fixture';
    app.properties.RSS_TOKEN = rssToken;
    expect(app.get(request(rssToken)).mime).toBe('RSS');
    expect(search).not.toHaveBeenCalled();
  });
});

describe('mail compose confirmation preview', () => {
  const draft = { to: 'recipient@example.test', subject: '架空の件名', message: '架空の本文\n二行目' };
  it('is disabled by default and needs an authenticated session when enabled', () => {
    const app = fixture();
    const { sessionToken } = app.login(idToken({}));
    expect(app.post({ action: 'compose_status', sessionToken })).toEqual(denied);
    expect(app.post({ action: 'prepare_compose', sessionToken, ...draft })).toEqual(denied);
    app.properties.COMPOSE_MODE = 'preview';
    expect(app.post({ action: 'prepare_compose', ...draft })).toEqual(denied);
    expect(app.post({ action: 'compose_status', sessionToken })).toEqual({ ok: true, mode: 'preview', account: '', zeSenders: [] });
  });

  it('rejects multiple destinations, line breaks in headers, and oversized or blank drafts', () => {
    const app = fixture();
    app.properties.COMPOSE_MODE = 'preview';
    const { sessionToken } = app.login(idToken({}));
    for (const invalid of [
      { to: 'one@example.test,two@example.test' }, { to: 'name <example@example.test>' },
      { subject: 'Header\r\nInjected' }, { message: ' ' }, { message: 'あ'.repeat(20001) },
    ]) {
      expect(app.post({ action: 'prepare_compose', sessionToken, ...draft, ...invalid }))
        .toEqual({ ok: false, error: 'invalid_draft' });
    }
    expect(app.post({ action: 'prepare_compose', sessionToken, ...draft, message: 'あ'.repeat(20000) }).ok).toBe(true);
  });

  it('only confirms the original draft and session before expiry without sending or returning draft data', () => {
    const app = fixture();
    app.properties.COMPOSE_MODE = 'preview';
    const { sessionToken } = app.login(idToken({}));
    const other = app.login(idToken({})).sessionToken;
    const prepare = app.post({ action: 'prepare_compose', sessionToken, ...draft });
    expect(prepare).toMatchObject({ ok: true, mode: 'preview' });
    expect(JSON.stringify(prepare)).not.toContain(draft.to);
    const confirm = patch => app.post({ action: 'confirm_compose', sessionToken, ...draft, ...patch });
    const rejected = { ok: false, error: 'confirmation_required' };
    expect(confirm()).toEqual(rejected);
    for (const patch of [{ to: 'another@example.test' }, { subject: '変更' }, { message: '変更' }, { sessionToken: other }]) {
      expect(confirm({ confirmation: prepare.confirmation, ...patch })).toEqual(rejected);
    }
    expect(confirm({ confirmation: prepare.confirmation })).toEqual({ ok: true, mode: 'preview', sent: false });
    app.at(now + 5 * 60 * 1000);
    expect(confirm({ confirmation: prepare.confirmation })).toEqual(rejected);
  });
});

describe('explicitly enabled mail dispatch', () => {
  const draft = { to: 'recipient@example.test', subject: '=1+2', message: 'private body fixture' };
  function setup() {
    const rows = [];
    const isLocked = { value: false };
    const log = {
      getLastRow: () => rows.length,
      appendRow: row => rows.push([...row]),
      getRange(start, col, len = 1, width = 1) {
        return {
          getValues: () => rows.slice(start - 1, start - 1 + len).map(r => r.slice(col - 1, col - 1 + width)),
          setValue: value => { rows[start - 1][col - 1] = value; },
          createTextFinder: value => ({
            matchEntireCell() { return this; },
            matchCase() { return this; },
            findAll: () => rows.slice(start - 1, start - 1 + len)
              .flatMap((r, i) => r[col - 1] === value ? [{ getRow: () => start + i }] : []),
          }),
        };
      },
    };
    const flush = vi.fn();
    const send = vi.fn(() => {
      expect(isLocked.value).toBe(true);
      expect(rows.at(-1)[6]).toBe('pending');
      expect(flush).toHaveBeenCalled();
    });
    const app = fixture({
      GmailApp: { sendEmail: send },
      SpreadsheetApp: { openById: () => ({ getSheetByName: () => log }), flush },
      LockService: { getScriptLock: () => ({
        tryLock: () => {
          if (isLocked.value) return false;
          isLocked.value = true;
          return true;
        },
        releaseLock: () => { isLocked.value = false; },
      }) },
    });
    const { sessionToken } = app.login(idToken({}));
    const post = (action, patch = {}) => app.post({ action, sessionToken, ...draft, ...patch });
    function live() {
      app.properties.COMPOSE_MODE = 'send';
      app.properties.COMPOSE_SEND_LOG_ID = 'fixture_id_never_use_in_prod';
    }
    return { app, post, live, rows, send, flush, isLocked };
  }

  it('refuses missing configuration or a preview proof, and accepts any valid recipient', () => {
    const s = setup();
    s.app.properties.COMPOSE_MODE = 'send';
    expect(s.post('compose_status')).toEqual(denied);
    s.app.properties.COMPOSE_MODE = 'preview';
    const { confirmation } = s.post('prepare_compose');
    s.live();
    // The recipient is free: preparing for a different valid address
    // succeeds in send mode (only the draft shape is validated).
    const prepared = s.post('prepare_compose', { to: 'alien@example.test' });
    expect(prepared.ok).toBe(true);
    expect(prepared.mode).toBe('send');
    expect(typeof prepared.confirmation).toBe('string');
    expect(s.post('prepare_compose', { to: 'not-an-address' })).toEqual({ ok: false, error: 'invalid_draft' });
    expect(s.post('confirm_compose', { confirmation })).toEqual({ ok: false, error: 'confirmation_required' });
    expect(s.send).not.toHaveBeenCalled();
  });

  it('reserves before dispatch, deduplicates a repeat and records no plaintext body', () => {
    const s = setup();
    s.live();
    const { confirmation } = s.post('prepare_compose');
    expect(s.post('confirm_compose', { confirmation })).toEqual({ ok: true, mode: 'send', sent: true });
    expect(s.post('confirm_compose', { confirmation })).toEqual({ ok: true, mode: 'send', sent: true, duplicate: true });
    s.app.at(now + 60_000);
    const renewed = s.post('prepare_compose').confirmation;
    expect(s.post('confirm_compose', { confirmation: renewed }).duplicate).toBe(true);
    expect(s.send).toHaveBeenCalledExactlyOnceWith(draft.to, draft.subject, draft.message);
    expect(s.rows[1][5]).toBe("'=1+2");
    expect(s.rows[1][6]).toBe('sent');
    expect(JSON.stringify(s.rows)).not.toContain(draft.message);
  });

  it('never retries an uncertain dispatch, even with a newly prepared confirmation', () => {
    const s = setup();
    s.live();
    s.send.mockImplementation(() => { throw new Error('uncertain delivery'); });
    const { confirmation } = s.post('prepare_compose');
    expect(s.post('confirm_compose', { confirmation }).error).toBe('delivery_unconfirmed');
    expect(s.rows[1][6]).toBe('unknown');
    s.app.at(now + 16 * 60_000);
    const renewed = s.post('prepare_compose').confirmation;
    expect(s.post('confirm_compose', { confirmation: renewed }).error).toBe('delivery_unconfirmed');
    expect(s.send).toHaveBeenCalledTimes(1);
  });

  it('does not dispatch if the reservation cannot be flushed or another confirmation holds the lock', () => {
    const s = setup();
    s.live();
    const { confirmation } = s.post('prepare_compose');
    s.isLocked.value = true;
    expect(s.post('confirm_compose', { confirmation }).error).toBe('busy');
    s.isLocked.value = false;
    s.flush.mockImplementationOnce(() => { throw new Error('Sheets unavailable'); });
    expect(s.post('confirm_compose', { confirmation })).toEqual(denied);
    expect(s.send).not.toHaveBeenCalled();
  });
});

describe('message detail and reply', () => {
  const original = {
    id: 'msgfixture1',
    threadId: 'threadfixture1',
    subject: '架空の用件',
    from: 'Sender Fixture <sender@example.test>',
    to: 'owner@example.test',
    cc: 'cc@example.test',
    replyTo: 'reply@example.test',
    date: new Date('2026-11-28T03:00:00.000Z'),
    body: '架空の本文です。\n二行目もあります。',
  };
  const replyText = '架空の返信です';

  function setup() {
    const rows = [];
    const isLocked = { value: false };
    const log = {
      getLastRow: () => rows.length,
      appendRow: row => rows.push([...row]),
      getRange(start, col, len = 1, width = 1) {
        return {
          getValues: () => rows.slice(start - 1, start - 1 + len).map(r => r.slice(col - 1, col - 1 + width)),
          setValue: value => { rows[start - 1][col - 1] = value; },
          createTextFinder: value => ({
            matchEntireCell() { return this; },
            matchCase() { return this; },
            findAll: () => rows.slice(start - 1, start - 1 + len)
              .flatMap((r, i) => r[col - 1] === value ? [{ getRow: () => start + i }] : []),
          }),
        };
      },
    };
    const flush = vi.fn();
    const reply = vi.fn(() => {
      expect(isLocked.value).toBe(true);
      expect(rows.at(-1)[6]).toBe('pending');
    });
    const message = {
      getId: () => original.id,
      getThread: () => ({ getId: () => original.threadId }),
      getSubject: () => original.subject,
      getFrom: () => original.from,
      getTo: () => original.to,
      getCc: () => original.cc,
      getReplyTo: () => original.replyTo,
      getDate: () => original.date,
      getPlainBody: () => original.body,
      isUnread: () => true,
      markRead: vi.fn(),
      reply,
    };
    const getMessageById = vi.fn(id => {
      if (id !== original.id) throw new Error('not found fixture');
      return message;
    });
    const app = fixture({
      GmailApp: { getMessageById },
      SpreadsheetApp: { openById: () => ({ getSheetByName: () => log }), flush },
      LockService: { getScriptLock: () => ({
        tryLock: () => {
          if (isLocked.value) return false;
          isLocked.value = true;
          return true;
        },
        releaseLock: () => { isLocked.value = false; },
      }) },
    });
    const { sessionToken } = app.login(idToken({}));
    const post = (action, patch = {}) => app.post({ action, sessionToken, ...patch });
    function live() {
      app.properties.COMPOSE_MODE = 'send';
      app.properties.COMPOSE_SEND_LOG_ID = 'fixture_id_never_use_in_prod';
    }
    return { app, post, live, rows, reply, getMessageById, message };
  }

  it('returns the full detail for a signed-in owner, marks it read, and rejects bad ids', () => {
    const s = setup();
    expect(s.post('message_detail', { messageId: original.id })).toEqual({
      ok: true,
      message: {
        id: original.id,
        threadId: original.threadId,
        subject: original.subject,
        from: original.from,
        to: original.to,
        cc: original.cc,
        replyTo: original.replyTo,
        date: original.date.toISOString(),
        body: original.body,
        truncated: false,
        isUnread: false,
      },
    });
    expect(s.message.markRead).toHaveBeenCalledTimes(1);
    expect(s.post('message_detail', { messageId: 'missing1' })).toEqual({ ok: false, error: 'not_found' });
    expect(s.post('message_detail', { messageId: 'bad id!' })).toEqual({ ok: false, error: 'invalid_message' });
    expect(s.post('message_detail', {})).toEqual({ ok: false, error: 'invalid_message' });
  });

  it('peek_message returns the detail without marking it read, and still needs a session', () => {
    const s = setup();
    const result = s.post('peek_message', { messageId: original.id });
    expect(result.ok).toBe(true);
    expect(result.message).toMatchObject({ id: original.id, body: original.body, isUnread: true });
    expect(s.message.markRead).not.toHaveBeenCalled();
    expect(s.app.post({ action: 'peek_message', messageId: original.id })).toEqual(denied);
    expect(s.post('peek_message', { messageId: 'bad id!' })).toEqual({ ok: false, error: 'invalid_message' });
  });

  it('prepares a reply with the server-derived recipient and subject, without sending in preview', () => {
    const s = setup();
    s.app.properties.COMPOSE_MODE = 'preview';
    const prepared = s.post('prepare_reply', { messageId: original.id, message: replyText });
    expect(prepared.ok).toBe(true);
    expect(prepared.mode).toBe('preview');
    expect(prepared.preview).toEqual({ to: original.from, subject: 'Re: ' + original.subject, message: replyText, from: '', cc: '' });
    expect(s.post('confirm_reply', { messageId: original.id, message: replyText, confirmation: prepared.confirmation }))
      .toEqual({ ok: true, mode: 'preview', sent: false });
    expect(s.reply).not.toHaveBeenCalled();
    expect(s.post('prepare_reply', { messageId: original.id, message: ' ' })).toEqual({ ok: false, error: 'invalid_draft' });
    expect(s.post('prepare_reply', { messageId: original.id, message: 'あ'.repeat(20000) }).ok).toBe(true);
    expect(s.post('prepare_reply', { messageId: original.id, message: 'あ'.repeat(20001) })).toEqual({ ok: false, error: 'invalid_draft' });
    expect(s.post('prepare_reply', { messageId: 'missing1', message: replyText })).toEqual({ ok: false, error: 'not_found' });
  });

  it('sends through the audited log in send mode, deduplicates, and never logs the body', () => {
    const s = setup();
    s.live();
    const { confirmation } = s.post('prepare_reply', { messageId: original.id, message: replyText });
    expect(s.post('confirm_reply', { messageId: original.id, message: replyText, confirmation }))
      .toEqual({ ok: true, mode: 'send', sent: true });
    expect(s.post('confirm_reply', { messageId: original.id, message: replyText, confirmation }))
      .toEqual({ ok: true, mode: 'send', sent: true, duplicate: true });
    expect(s.reply).toHaveBeenCalledExactlyOnceWith(replyText);
    expect(s.rows[1][3]).toBe('reply');
    expect(s.rows[1][6]).toBe('sent');
    expect(JSON.stringify(s.rows)).not.toContain(replyText);
    // A proof minted for another message or another text does not confirm.
    const other = s.post('prepare_reply', { messageId: original.id, message: '別の返信' });
    expect(s.post('confirm_reply', { messageId: original.id, message: replyText, confirmation: other.confirmation }))
      .toEqual({ ok: false, error: 'confirmation_required' });
  });

  it('never retries an uncertain reply dispatch', () => {
    const s = setup();
    s.live();
    s.reply.mockImplementation(() => { throw new Error('uncertain delivery'); });
    const { confirmation } = s.post('prepare_reply', { messageId: original.id, message: replyText });
    expect(s.post('confirm_reply', { messageId: original.id, message: replyText, confirmation }).error)
      .toBe('delivery_unconfirmed');
    expect(s.rows[1][6]).toBe('unknown');
    s.app.at(now + 16 * 60_000);
    const renewed = s.post('prepare_reply', { messageId: original.id, message: replyText }).confirmation;
    expect(s.post('confirm_reply', { messageId: original.id, message: replyText, confirmation: renewed }).error)
      .toBe('delivery_unconfirmed');
    expect(s.reply).toHaveBeenCalledTimes(1);
  });
});

describe('ai-gas bridge fixtures', () => {
  const token = 'fixture-bridge-token-not-real-123456789';
  const input = { action: 'bridge_preview_send', id: 'test-number', round: 2, message: 'fictional outgoing', token };
  it('fails closed without fixture mode or the internal token, and cannot use a web session', () => {
    const app = fixture();
    app.properties.API_TOKEN = token;
    expect(app.post(input)).toEqual(denied);
    app.properties.BRIDGE_MODE = 'fixture';
    const { sessionToken } = app.login(idToken({}));
    for (const attempt of [undefined, 'x'.repeat(40), sessionToken]) {
      expect(app.post({ ...input, token: attempt })).toEqual(denied);
    }
  });
  it('returns an explicit no-send acknowledgment and stable, tagged fixture replies', () => {
    const app = fixture();
    app.properties.API_TOKEN = token;
    app.properties.BRIDGE_MODE = 'fixture';
    expect(app.post(input)).toEqual({
      ok: true, mode: 'fixture', sent: false, ref: 'fixture-send:test-number:2',
    });
    const req = { ...input, action: 'bridge_preview_replies' };
    const reply = app.post(req);
    expect(reply).toMatchObject({ ok: true, mode: 'fixture', replies: [{ id: 'fixture-reply:test-number:2',
      subject: '[ai-gas:test-number] 架空の返信', attachments: [] }] });
    expect(app.post(req)).toEqual(reply);
    expect(JSON.stringify(reply)).not.toContain(token);
    expect(JSON.stringify(reply)).not.toContain(input.message);
    expect(app.post({ ...input, id: 'id] header' })).toEqual({ ok: false, error: 'invalid_request' });
    expect(app.post({ ...input, round: 0 })).toEqual({ ok: false, error: 'invalid_request' });
  });
});

describe('ai-gas bridge live', () => {
  const token = 'live-bridge-token-not-real-1234567890';
  const muse = 'claude-fixture@example.test';
  const id = 'test-conversation';
  const tag = '[ai-gas:' + id + ']';

  function message(overrides = {}) {
    return {
      from: muse, date: new Date('2026-11-28T10:00:00.000Z'), id: 'msg-1',
      subject: tag + ' 質問', body: '架空の返信本文', attachments: [],
      reply: vi.fn(),
      getFrom() { return this.from; },
      getDate() { return this.date; },
      getId() { return this.id; },
      getSubject() { return this.subject; },
      getPlainBody() { return this.body; },
      getAttachments() { return this.attachments; },
      ...overrides,
    };
  }
  function thread(messages) {
    return {
      messages, markRead: vi.fn(), moveToArchive: vi.fn(),
      getMessages() { return this.messages; },
    };
  }
  function setup(threads = [], extra = {}) {
    const sendEmail = vi.fn(() => ({ getId: () => 'thread-new' }));
    const search = vi.fn(() => threads);
    const app = fixture({ GmailApp: { sendEmail, search }, ...extra });
    app.properties.API_TOKEN = token;
    app.properties.BRIDGE_MODE = 'live';
    return { app, sendEmail, search };
  }
  const base = { id, round: 1, token };

  it('fails closed without live mode or the internal token, and preview actions stay off', () => {
    const { app } = setup();
    const send = { ...base, action: 'bridge_send', to: muse, subject: tag + ' q', message: 'body' };
    expect(app.post({ ...send, token: 'x'.repeat(40) })).toEqual(denied);
    app.properties.BRIDGE_MODE = 'fixture';
    expect(app.post(send)).toEqual(denied);
    app.properties.BRIDGE_MODE = 'live';
    expect(app.post({ action: 'bridge_preview_send', id, round: 1, message: 'x', token })).toEqual(denied);
    expect(app.post({ ...send, id: 'bad]id' })).toEqual({ ok: false, error: 'invalid_request' });
  });

  it('sends a new mail once and reports an unconfirmed failure without details', () => {
    const { app, sendEmail } = setup();
    const send = { ...base, action: 'bridge_send', to: muse, subject: tag + ' q', message: '架空の質問' };
    expect(app.post(send)).toEqual({ ok: true, mode: 'live', sent: true, ref: 'live-send:thread-new' });
    expect(sendEmail).toHaveBeenCalledExactlyOnceWith(muse, tag + ' q', '架空の質問');
    sendEmail.mockImplementation(() => { throw new Error('smtp detail must not leak'); });
    const failed = app.post(send);
    expect(failed).toEqual({ ok: false, error: 'delivery_unconfirmed' });
    expect(JSON.stringify(failed)).not.toContain('smtp');
  });

  it('recognises the account sender anonymously only via a sole allowlisted address', () => {
    // Regression: anonymous execution has no effective-user email,
    // so a bridge_send naming the account as From was rejected as
    // an unknown sender and the mail never left.
    const anonymous = { Session: { getEffectiveUser: () => ({ getEmail: () => '' }) } };
    const send = { ...base, action: 'bridge_send', from: gmail, to: muse, subject: tag + ' q', message: 'body' };
    const sole = setup([], anonymous);
    sole.app.properties.ALLOWED_EMAILS = gmail;
    expect(sole.app.post(send)).toEqual({ ok: true, mode: 'live', sent: true, ref: 'live-send:thread-new' });
    expect(sole.sendEmail).toHaveBeenCalledExactlyOnceWith(muse, tag + ' q', 'body');
    // Several allowlisted addresses: no safe guess, fail closed.
    const several = setup([], anonymous);
    expect(several.app.post(send)).toEqual({ ok: false, error: 'invalid_request' });
    expect(several.sendEmail).not.toHaveBeenCalled();
    // A sender that is not the account still fails closed.
    const other = setup([], anonymous);
    other.app.properties.ALLOWED_EMAILS = gmail;
    expect(other.app.post({ ...send, from: work })).toEqual({ ok: false, error: 'invalid_request' });
    expect(other.sendEmail).not.toHaveBeenCalled();
  });

  it('does not silently send a ze.gs sender through Gmail', () => {
    const { app, sendEmail } = setup();
    const send = { ...base, action: 'bridge_send', from: 'sender@ze.gs', to: muse, subject: tag + ' q', message: 'body' };
    expect(app.post(send)).toEqual({ ok: false, error: 'invalid_request' });
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it('replies to the newest Muse message and archives every tagged thread', () => {
    const older = message({ id: 'msg-old', date: new Date('2026-11-28T09:00:00.000Z') });
    const newer = message({ id: 'msg-new', date: new Date('2026-11-28T11:00:00.000Z') });
    const mine = message({ id: 'msg-mine', from: 'owner-fixture@gmail.com' });
    const t1 = thread([older, mine]);
    const t2 = thread([newer]);
    const { app, sendEmail } = setup([t1, t2]);
    const result = app.post({ ...base, action: 'bridge_reply', museEmail: muse, subject: 'Re: ' + tag + ' q', message: '架空の追加質問' });
    expect(result).toMatchObject({ ok: true, mode: 'live', sent: true, via: 'reply' });
    expect(newer.reply).toHaveBeenCalledExactlyOnceWith('架空の追加質問');
    expect(older.reply).not.toHaveBeenCalled();
    expect(sendEmail).not.toHaveBeenCalled();
    for (const t of [t1, t2]) {
      expect(t.markRead).toHaveBeenCalled();
      expect(t.moveToArchive).toHaveBeenCalled();
    }
  });

  it('falls back to a new addressed mail when Muse has not replied, and reports a missing thread', () => {
    const mine = message({ id: 'msg-mine', from: 'owner-fixture@gmail.com' });
    const s1 = setup([thread([mine])]);
    const result = s1.app.post({ ...base, action: 'bridge_reply', museEmail: muse, subject: 'Re: ' + tag + ' q', message: '続き' });
    expect(result).toMatchObject({ ok: true, via: 'new' });
    expect(s1.sendEmail).toHaveBeenCalledExactlyOnceWith(muse, 'Re: ' + tag + ' q', '続き');
    const s2 = setup([]);
    expect(s2.app.post({ ...base, action: 'bridge_reply', museEmail: muse, subject: 'Re: x', message: '続き' }))
      .toEqual({ ok: false, error: 'thread_not_found' });
  });

  it('collects only unseen Muse replies, with image attachments as base64', () => {
    const png = {
      getContentType: () => 'image/png', getSize: () => 3,
      getBytes: () => new Uint8Array([1, 2, 3]), getName: () => 'shot.png',
    };
    const pdf = {
      getContentType: () => 'application/pdf', getSize: () => 3,
      getBytes: () => new Uint8Array([1, 2, 3]), getName: () => 'doc.pdf',
    };
    const seenMsg = message({ id: 'msg-seen' });
    const fresh = message({ id: 'msg-fresh', attachments: [png, pdf] });
    const mine = message({ id: 'msg-mine', from: 'owner-fixture@gmail.com' });
    const { app } = setup([thread([seenMsg, fresh, mine])]);
    const result = app.post({ ...base, action: 'bridge_replies', museEmail: muse, seen: ['msg-seen'] });
    expect(result.ok).toBe(true);
    expect(result.mode).toBe('live');
    expect(result.replies).toHaveLength(1);
    expect(result.replies[0]).toMatchObject({
      id: 'msg-fresh', subject: tag + ' 質問', message: '架空の返信本文',
      receivedAt: '2026-11-28T10:00:00.000Z',
      attachments: [{ name: 'shot.png', contentType: 'image/png', dataBase64: 'AQID' }],
    });
    expect(app.post({ ...base, action: 'bridge_replies', museEmail: 'not-an-email', seen: [] }))
      .toEqual({ ok: false, error: 'invalid_request' });
    expect(app.post({ ...base, action: 'bridge_replies', museEmail: muse, seen: ['x'.repeat(65)] }))
      .toEqual({ ok: false, error: 'invalid_request' });
  });

  it('skips oversized images and stops at the per-reply attachment cap', () => {
    const image = (name, size) => ({
      getContentType: () => 'image/png', getSize: () => size,
      getBytes: () => new Uint8Array([1, 2, 3]), getName: () => name,
    });
    const fresh = message({
      id: 'msg-caps',
      attachments: [
        image('big.png', 5 * 1024 * 1024 + 1),
        image('a.png', 3), image('b.png', 3), image('c.png', 3), image('d.png', 3),
        image('e.png', 3),
      ],
    });
    const { app } = setup([thread([fresh])]);
    const result = app.post({ ...base, action: 'bridge_replies', museEmail: muse, seen: [] });
    expect(result.ok).toBe(true);
    expect(result.replies).toHaveLength(1);
    // The oversized image is skipped without consuming a slot, and
    // only the first four fitting images are kept, in original order.
    expect(result.replies[0].attachments.map(a => a.name)).toEqual(['a.png', 'b.png', 'c.png', 'd.png']);
  });
});

describe('mail search and thread detail', () => {
  const fakeAttachment = (name, size = 100) => ({
    getName: () => name, getContentType: () => 'application/pdf', getSize: () => size,
  });
  const fakeMessage = (id, date, body = '本文 ' + id, extra = {}) => ({
    getId: () => id,
    getSubject: () => '件名 ' + id,
    getFrom: () => 'Sender <s@example.test>',
    getTo: () => 'owner@example.test',
    getCc: () => extra.cc || '',
    getReplyTo: () => extra.replyTo || '',
    getDate: () => new Date(date),
    getPlainBody: () => body,
    isUnread: () => extra.unread === true,
    getAttachments: () => extra.attachments || [],
    getThread: () => ({ getId: () => extra.threadId || 'thread-' + id }),
  });
  const fakeThread = (id, subject, ...messages) => ({
    getId: () => id,
    getFirstMessageSubject: () => subject,
    getMessages: () => messages,
    getLastMessageDate: () => messages[messages.length - 1].getDate(),
    markRead: vi.fn(),
  });

  function searchApp(threads, searchImpl) {
    const search = vi.fn(searchImpl || ((_query, start, max) => threads.slice(start, start + max)));
    const app = fixture({ GmailApp: { search } });
    const { sessionToken } = app.login(idToken({}));
    return { app, search, sessionToken };
  }

  it('requires a signed-in session and never searches anonymously', () => {
    const search = vi.fn(() => []);
    const app = fixture({ GmailApp: { search } });
    expect(app.post({ action: 'search_threads', query: '', page: 0 })).toEqual(denied);
    expect(app.post({ action: 'thread_detail', threadId: 'thread1' })).toEqual(denied);
    expect(search).not.toHaveBeenCalled();
  });

  it('defaults an empty query to all mail and maps thread summaries from the newest message', () => {
    const older = fakeMessage('aaa111', '2026-11-28T10:00:00Z', '古い本文', { unread: true });
    const newer = fakeMessage('bbb222', '2026-11-28T12:00:00Z', '新しい\n本文です', {
      attachments: [fakeAttachment('doc.pdf')],
    });
    const thread = fakeThread('thread1', '件名 aaa111', older, newer);
    const { app, search, sessionToken } = searchApp([thread]);
    const result = app.post({ action: 'search_threads', sessionToken, query: '  ', page: 0 });
    expect(search).toHaveBeenCalledExactlyOnceWith('in:anywhere -in:spam -in:trash', 0, 200);
    expect(result).toEqual({
      ok: true, page: 0, pageSize: 10, hasMore: false,
      threads: [{
        threadId: 'thread1', subject: '件名 aaa111', from: 'Sender <s@example.test>',
        date: '2026-11-28T12:00:00.000Z', snippet: '新しい 本文です',
        messageCount: 2, isUnread: true, hasAttachment: true,
      }],
    });
  });

  it('passes a typed query through unchanged and fetches the window for the page', () => {
    const { app, search, sessionToken } = searchApp([]);
    const result = app.post({ action: 'search_threads', sessionToken, query: 'from:boss@example.test', page: 2 });
    expect(search).toHaveBeenCalledExactlyOnceWith('from:boss@example.test', 0, 200);
    expect(result).toEqual({ ok: true, page: 2, pageSize: 10, hasMore: false, threads: [] });
  });

  it('orders threads by their newest message, not by the search order', () => {
    const active = fakeThread('active', '件名 active',
      fakeMessage('a1', '2026-11-28T10:00:00Z'),
      fakeMessage('a2', '2026-11-28T18:00:00Z'));
    const stale = fakeThread('stale', '件名 stale',
      fakeMessage('s1', '2026-11-28T12:00:00Z'));
    // Gmail returns the stale thread first (e.g. ordered by first message).
    const { app, sessionToken } = searchApp([stale, active]);
    const result = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(result.threads.map(t => t.threadId)).toEqual(['active', 'stale']);
  });

  it('keeps the newest-first order across page boundaries', () => {
    const threads = Array.from({ length: 30 }, (_, i) =>
      fakeThread('t' + i, '件名 ' + i,
        fakeMessage('m' + i, new Date(Date.UTC(2026, 10, 28, i)).toISOString())));
    // Hand the threads over oldest-first, as a misordered search would.
    const { app, sessionToken } = searchApp(threads);
    const page0 = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(page0.threads.map(t => t.threadId)).toEqual(
      Array.from({ length: 10 }, (_, i) => 't' + (29 - i)));
    expect(page0.hasMore).toBe(true);
    const page1 = app.post({ action: 'search_threads', sessionToken, query: '', page: 1 });
    expect(page1.threads.map(t => t.threadId)).toEqual(Array.from({ length: 10 }, (_, i) => 't' + (19 - i)));
    expect(page1.hasMore).toBe(true);
    const page2 = app.post({ action: 'search_threads', sessionToken, query: '', page: 2 });
    expect(page2.threads.map(t => t.threadId)).toEqual(Array.from({ length: 10 }, (_, i) => 't' + (9 - i)));
    expect(page2.hasMore).toBe(false);
  });

  it('surfaces an active thread buried past the first page of the search order', () => {
    const threads = Array.from({ length: 29 }, (_, i) =>
      fakeThread('t' + i, '件名 ' + i,
        fakeMessage('m' + i, new Date(Date.UTC(2026, 10, 28, 0, (i + 1) * 30)).toISOString())));
    const active = fakeThread('active', '件名 active',
      fakeMessage('a1', '2026-11-28T00:30:00Z'),
      fakeMessage('a2', '2026-11-28T23:59:00Z'));
    // The search order places the active thread last (by its first message).
    const { app, sessionToken } = searchApp([...threads, active]);
    const page0 = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(page0.threads[0].threadId).toBe('active');
    expect(page0.threads).toHaveLength(10);
  });

  const jwksResponse = () => ({
    getResponseCode: () => 200,
    getContentText: () => JSON.stringify({ keys: [jwk] }),
    getHeaders: () => ({ 'Cache-Control': 'public, max-age=1000' }),
  });

  const metaMessage = (id, { from, subject, date, snippet, labels, parts } = {}) => ({
    id,
    internalDate: String(Date.parse(date || '2026-11-28T12:00:00Z')),
    snippet: snippet ?? ('preview ' + id),
    ...(labels ? { labelIds: labels } : {}),
    payload: {
      headers: [
        ...(from ? [{ name: 'From', value: from }] : []),
        ...(subject ? [{ name: 'Subject', value: subject }] : []),
      ],
      ...(parts ? { parts } : {}),
    },
  });

  // listPages: payloads for messages.list, in call order.
  // threadPayloads: threadId -> payload for threads.get ({ code } to fail).
  function apiApp(listPages, threadPayloads, { appThreads = {}, failThreadsFetch = false } = {}) {
    const search = vi.fn(() => { throw new Error('GmailApp.search must not be used'); });
    const getThreadById = vi.fn(id => appThreads[id] ?? null);
    const app = fixture({
      GmailApp: { search, getThreadById },
      ScriptApp: { getOAuthToken: () => 'test-token' },
    });
    const { sessionToken } = app.login(idToken({}));
    app.fetch.mockClear();
    let listCallCount = 0;
    app.fetch.mockImplementation(url => {
      const text = String(url);
      if (text.includes('/messages?')) {
        const payload = listPages[Math.min(listCallCount++, listPages.length - 1)];
        if (payload.throw) throw new Error('api down');
        return {
          getResponseCode: () => payload.code ?? 200,
          getContentText: () => JSON.stringify(payload.body),
          getHeaders: () => ({}),
        };
      }
      if (text.includes('/threads/')) {
        if (failThreadsFetch) throw new Error('api down');
        const id = decodeURIComponent(text.split('/threads/')[1].split('?')[0]);
        const payload = threadPayloads[id];
        return {
          getResponseCode: () => payload?.code ?? 200,
          getContentText: () => JSON.stringify(payload?.body ?? {}),
          getHeaders: () => ({}),
        };
      }
      return jwksResponse();
    });
    return { app, search, getThreadById, sessionToken };
  }

  const metaThread = (id, messages) => ({ body: { id, messages } });
  const singleMeta = id => metaThread(id, [metaMessage('m-' + id, {
    from: id + '@example.test', subject: '件名 ' + id,
  })]);

  it('orders threads by the API stream and builds summaries from metadata', () => {
    const listPages = [{ body: { messages: [
      { id: 'm3', threadId: 'b' }, { id: 'm2', threadId: 'a' },
      { id: 'm1', threadId: 'b' }, { id: 'm0', threadId: 'c' },
    ] } }];
    const threadPayloads = {
      b: metaThread('b', [
        metaMessage('b1', { from: 'b@example.test', subject: 'Bの件名', date: '2026-11-28T10:00:00Z' }),
        metaMessage('b2', { from: 'B Sender <b@example.test>', date: '2026-11-28T18:00:00Z',
          snippet: 'Tom &amp; Jerry', labels: ['UNREAD'], parts: [{ filename: 'a.pdf' }, {}] }),
      ]),
      a: singleMeta('a'),
      c: singleMeta('c'),
    };
    const { app, search, getThreadById, sessionToken } = apiApp(listPages, threadPayloads);
    const result = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(result.threads.map(t => t.threadId)).toEqual(['b', 'a', 'c']);
    expect(result.threads[0]).toEqual({
      threadId: 'b', subject: 'Bの件名', from: 'B Sender <b@example.test>',
      date: '2026-11-28T18:00:00.000Z', snippet: 'Tom & Jerry',
      messageCount: 2, isUnread: true, hasAttachment: true,
    });
    expect(result.threads[1]).toMatchObject({ isUnread: false, hasAttachment: false, messageCount: 1 });
    expect(result.hasMore).toBe(false);
    expect(search).not.toHaveBeenCalled();
    expect(getThreadById).not.toHaveBeenCalled();
    const listCall = app.fetch.mock.calls.find(([url]) => String(url).includes('/messages?'));
    expect(listCall[1].headers.Authorization).toBe('Bearer test-token');
    expect(new URL(listCall[0]).searchParams.get('q')).toBe('in:anywhere -in:spam -in:trash');
    const threadCall = app.fetch.mock.calls.find(([url]) => String(url).includes('/threads/'));
    const params = new URL(threadCall[0]).searchParams;
    expect(params.get('format')).toBe('metadata');
    expect(params.getAll('metadataHeaders')).toEqual(['Subject', 'From']);
    expect(params.get('fields')).toBe('id,messages(internalDate,labelIds,snippet,payload(headers(name,value),parts(filename)))');
  });

  it('pages through the API stream until the requested page is filled', () => {
    const ids = Array.from({ length: 60 }, (_, i) => 't' + i);
    const threadPayloads = Object.fromEntries(ids.map(id => [id, singleMeta(id)]));
    const pageOf = (list, token) => ({ body: {
      messages: list.map(id => ({ id: 'm-' + id, threadId: id })),
      ...(token ? { nextPageToken: token } : {}),
    } });
    const { app, sessionToken } = apiApp(
      [pageOf(ids.slice(0, 15), 'tok2'), pageOf(ids.slice(15))], threadPayloads);
    const result = app.post({ action: 'search_threads', sessionToken, query: 'x', page: 1 });
    expect(result.threads.map(t => t.threadId)).toEqual(ids.slice(10, 20));
    const summaryCalls = app.fetch.mock.calls.filter(([url]) => String(url).includes('/threads/'));
    expect(summaryCalls).toHaveLength(10);
    expect(summaryCalls.map(([url]) => new URL(url).pathname.split('/').at(-1))).toEqual(ids.slice(10, 20));
    expect(result.hasMore).toBe(true);
    const listCalls = app.fetch.mock.calls.filter(([url]) => String(url).includes('/messages?'));
    expect(listCalls).toHaveLength(2);
    expect(new URL(listCalls[1][0]).searchParams.get('pageToken')).toBe('tok2');
  });

  it('stops paging the API at the page cap and still reports hasMore', () => {
    const threadPayloads = {};
    const listPages = [0, 1, 2].map(p => ({ body: {
      messages: Array.from({ length: 4 }, (_, i) => {
        const id = 'p' + p + 't' + i;
        threadPayloads[id] = singleMeta(id);
        return { id: 'm-' + id, threadId: id };
      }),
      nextPageToken: 'tok' + (p + 2),
    } }));
    const { app, sessionToken } = apiApp(listPages, threadPayloads);
    const result = app.post({ action: 'search_threads', sessionToken, query: 'x', page: 0 });
    expect(result.threads).toHaveLength(10);
    expect(result.hasMore).toBe(true);
    const listCalls = app.fetch.mock.calls.filter(([url]) => String(url).includes('/messages?'));
    expect(listCalls).toHaveLength(3);
  });

  it('returns an empty page when the API finds nothing', () => {
    const { app, search, sessionToken } = apiApp([{ body: { resultSizeEstimate: 0 } }], {});
    const result = app.post({ action: 'search_threads', sessionToken, query: 'zzz', page: 0 });
    expect(result).toMatchObject({ ok: true, hasMore: false, threads: [] });
    expect(search).not.toHaveBeenCalled();
  });

  it('recovers only unavailable metadata rows in the original API order', () => {
    const ids = ['first', 'limited', 'gone', 'unavailable', 'last'];
    const listPages = [{ body: { messages: ids.map(id => ({ id: 'm-' + id, threadId: id })) } }];
    const threadPayloads = {
      first: singleMeta('first'),
      limited: { code: 429 },
      gone: { code: 404 },
      unavailable: { code: 503 },
      last: singleMeta('last'),
    };
    const appThreads = Object.fromEntries(['limited', 'unavailable'].map(id => [
      id, fakeThread(id, '件名 ' + id, fakeMessage('m-' + id, '2026-11-29T12:00:00Z')),
    ]));
    const { app, search, getThreadById, sessionToken } = apiApp(listPages, threadPayloads, { appThreads });
    const result = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(result).toMatchObject({ ok: true, hasMore: false });
    expect(result.threads.map(t => t.threadId)).toEqual(['first', 'limited', 'unavailable', 'last']);
    expect(getThreadById.mock.calls).toEqual([['limited'], ['unavailable']]);
    expect(search).not.toHaveBeenCalled();
  });

  it('recovers when every metadata response is temporarily unavailable', () => {
    const ids = ['a', 'b'];
    const listPages = [{ body: { messages: ids.map(id => ({ id: 'm-' + id, threadId: id })) } }];
    const threadPayloads = { a: { code: 503 }, b: { code: 503 } };
    const appThreads = Object.fromEntries(ids.map(id => [
      id, fakeThread(id, '件名 ' + id, fakeMessage('m-' + id, '2026-11-29T12:00:00Z')),
    ]));
    const { app, getThreadById, sessionToken } = apiApp(listPages, threadPayloads, { appThreads });
    const result = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(result.threads.map(t => t.threadId)).toEqual(ids);
    expect(getThreadById.mock.calls).toEqual([['a'], ['b']]);
  });

  it('returns a search error if neither source can load an expected thread', () => {
    const listPages = [{ body: { messages: [
      { id: 'm-a', threadId: 'a' }, { id: 'm-b', threadId: 'b' },
    ] } }];
    const threadPayloads = { a: singleMeta('a'), b: { code: 503 } };
    const broken = { getMessages: () => { throw new Error('GmailApp unavailable'); } };
    for (const appThreads of [{}, { b: broken }]) {
      const { app, sessionToken } = apiApp(listPages, threadPayloads, { appThreads });
      expect(app.post({ action: 'search_threads', sessionToken, query: '', page: 0 }))
        .toEqual({ ok: false, error: 'search_failed' });
    }
  });

  it('uses GmailApp when a 200 response has no usable thread metadata', () => {
    const listPages = [{ body: { messages: [{ id: 'm-a', threadId: 'a' }] } }];
    const appThreads = { a: fakeThread('a', '件名 a', fakeMessage('m-a', '2026-11-29T12:00:00Z')) };
    const { app, getThreadById, sessionToken } = apiApp(listPages, { a: metaThread('a', []) }, { appThreads });
    const result = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(result.threads.map(t => t.threadId)).toEqual(['a']);
    expect(getThreadById.mock.calls).toEqual([['a']]);
  });

  it('builds summaries via GmailApp when the metadata fetch itself fails', () => {
    const listPages = [{ body: { messages: [
      { id: 'm2', threadId: 'a' }, { id: 'm1', threadId: 'b' },
    ] } }];
    const appThreads = {
      a: fakeThread('a', '件名 a', fakeMessage('a1', '2026-11-28T12:00:00Z')),
      b: fakeThread('b', '件名 b', fakeMessage('b1', '2026-11-28T13:00:00Z')),
    };
    const { app, getThreadById, sessionToken } = apiApp(listPages, {}, { appThreads, failThreadsFetch: true });
    const result = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(result.threads.map(t => t.threadId)).toEqual(['a', 'b']);
    expect(getThreadById).toHaveBeenCalledTimes(2);
  });

  it('falls back to the GmailApp window order when the API is unavailable', () => {
    const older = fakeMessage('a1', '2026-11-28T10:00:00Z');
    const newer = fakeMessage('a2', '2026-11-28T18:00:00Z');
    const active = fakeThread('active', '件名 active', older, newer);
    const stale = fakeThread('stale', '件名 stale', fakeMessage('s1', '2026-11-28T12:00:00Z'));
    for (const apiPages of [[{ code: 500, body: {} }], [{ throw: true }]]) {
      const search = vi.fn(() => [stale, active]);
      const app = fixture({
        GmailApp: { search },
        ScriptApp: { getOAuthToken: () => 'test-token' },
      });
      const { sessionToken } = app.login(idToken({}));
      app.fetch.mockImplementation(url => String(url).startsWith('https://gmail.googleapis.com/')
        ? (apiPages[0].throw
          ? (() => { throw new Error('api down'); })()
          : { getResponseCode: () => 500, getContentText: () => '{}', getHeaders: () => ({}) })
        : { getResponseCode: () => 200, getContentText: () => JSON.stringify({ keys: [jwk] }), getHeaders: () => ({ 'Cache-Control': 'public, max-age=1000' }) });
      const result = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
      expect(result.threads.map(t => t.threadId)).toEqual(['active', 'stale']);
      expect(search).toHaveBeenCalled();
    }
  });

  it('reports hasMore when more threads remain beyond the page', () => {
    const threads = Array.from({ length: 15 }, (_, i) =>
      fakeThread('t' + i, '件名 ' + i, fakeMessage('m' + i, '2026-11-28T12:00:00Z')));
    const { app, sessionToken } = searchApp(threads);
    const result = app.post({ action: 'search_threads', sessionToken, query: 'x', page: 0 });
    expect(result.hasMore).toBe(true);
    expect(result.threads).toHaveLength(10);
    const lastPage = app.post({ action: 'search_threads', sessionToken, query: 'x', page: 1 });
    expect(lastPage.hasMore).toBe(false);
    expect(lastPage.threads).toHaveLength(5);
  });

  it('rejects malformed queries and pages', () => {
    const { app, search, sessionToken } = searchApp([]);
    for (const patch of [
      { query: 'a'.repeat(201) }, { query: 'bad\nquery' }, { query: 42 },
      { page: -1 }, { page: 1.5 }, { page: '1' }, { page: 101 },
    ]) {
      expect(app.post({ action: 'search_threads', sessionToken, query: '', page: 0, ...patch }))
        .toEqual({ ok: false, error: 'invalid_query' });
    }
    expect(search).not.toHaveBeenCalled();
  });

  it('skips unreadable or empty threads and fails closed when search itself fails', () => {
    const broken = { getId: () => 'broken', getMessages: () => { throw new Error('unreadable'); } };
    const empty = fakeThread('empty', '件名', );
    const good = fakeThread('good', '件名 m1', fakeMessage('m1', '2026-11-28T12:00:00Z'));
    const { app, sessionToken } = searchApp([broken, empty, good]);
    const result = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(result.ok).toBe(true);
    expect(result.threads.map(t => t.threadId)).toEqual(['good']);

    const failing = searchApp([], () => { throw new Error('gmail down'); });
    expect(failing.app.post({ action: 'search_threads', sessionToken: failing.sessionToken, query: '', page: 0 }))
      .toEqual({ ok: false, error: 'search_failed' });
  });

  it('returns a whole thread with attachment metadata, marks it read, and validates the id', () => {
    const first = fakeMessage('m1', '2026-11-28T10:00:00Z', '一行目', { attachments: [fakeAttachment('a.pdf', 42)], cc: 'cc@example.test', replyTo: 'reply@example.test' });
    const second = fakeMessage('m2', '2026-11-28T11:00:00Z', '二行目', { unread: true });
    const thread = fakeThread('thread9', '件名 m1', first, second);
    const getThreadById = vi.fn(id => {
      if (id !== 'thread9') throw new Error('not found fixture');
      return thread;
    });
    const app = fixture({ GmailApp: { getThreadById } });
    const { sessionToken } = app.login(idToken({}));
    const result = app.post({ action: 'thread_detail', sessionToken, threadId: 'thread9' });
    expect(result.ok).toBe(true);
    expect(result.thread.id).toBe('thread9');
    expect(result.thread.messages).toHaveLength(2);
    expect(result.thread.messages[0]).toMatchObject({
      id: 'm1', isUnread: false, truncated: false,
      from: 'Sender <s@example.test>', to: 'owner@example.test',
      cc: 'cc@example.test', replyTo: 'reply@example.test',
      attachments: [{ name: 'a.pdf', contentType: 'application/pdf', size: 42 }],
    });
    expect(result.thread.messages[1]).toMatchObject({ id: 'm2', isUnread: false, attachments: [] });
    expect(thread.markRead).toHaveBeenCalledTimes(1);
    expect(app.post({ action: 'thread_detail', sessionToken, threadId: 'missing1' }))
      .toEqual({ ok: false, error: 'not_found' });
    expect(app.post({ action: 'thread_detail', sessionToken, threadId: 'bad id!' }))
      .toEqual({ ok: false, error: 'invalid_thread' });
    expect(app.post({ action: 'thread_detail', sessionToken }))
      .toEqual({ ok: false, error: 'invalid_thread' });

    // peek_thread: same payload, no mark-read, session still required.
    thread.markRead.mockClear();
    const peeked = app.post({ action: 'peek_thread', sessionToken, threadId: 'thread9' });
    expect(peeked.ok).toBe(true);
    expect(peeked.thread.messages).toHaveLength(2);
    expect(peeked.thread.messages[1].isUnread).toBe(true);
    expect(thread.markRead).not.toHaveBeenCalled();
    expect(app.post({ action: 'peek_thread', threadId: 'thread9' })).toEqual(denied);
  });
});

describe('share link sign-in', () => {
  const issue = app => {
    const session = app.login(idToken({}));
    return app.post({ action: 'issue_share_link', sessionToken: session.sessionToken });
  };

  it('requires a session to issue a link', () => {
    const app = fixture();
    expect(app.post({ action: 'issue_share_link' })).toEqual(denied);
    expect(app.post({ action: 'issue_share_link', sessionToken: 'bogus.token' })).toEqual(denied);
    expect(app.properties.SHARE_TOKEN_HASH).toBeUndefined();
  });

  it('issues a one-month link, stores only its hash, and exchanges it for a session', () => {
    const app = fixture();
    const issued = issue(app);
    expect(issued.ok).toBe(true);
    expect(issued.token).toMatch(/^[0-9a-f]{64}$/);
    expect(issued.expiresAt).toBe(new Date(now + ttl).toISOString());
    expect(app.properties.SHARE_TOKEN_HASH).toMatch(/^[0-9a-f]{64}$/);
    expect(app.properties.SHARE_TOKEN_HASH).not.toBe(issued.token);
    expect(app.properties.SHARE_EMAIL).toBe(gmail);

    const exchanged = app.post({ action: 'validate_share', share_token: issued.token });
    expect(exchanged.ok).toBe(true);
    expect(app.validate(exchanged.sessionToken))
      .toEqual({ ok: true, expiresAt: exchanged.expiresAt });
  });

  it('rejects wrong, malformed, and unissued tokens', () => {
    const app = fixture();
    expect(app.post({ action: 'validate_share', share_token: 'a'.repeat(64) })).toEqual(denied);
    const issued = issue(app);
    const wrong = (issued.token[0] === 'a' ? 'b' : 'a') + issued.token.slice(1);
    expect(app.post({ action: 'validate_share', share_token: wrong })).toEqual(denied);
    expect(app.post({ action: 'validate_share', share_token: issued.token.toUpperCase() })).toEqual(denied);
    expect(app.post({ action: 'validate_share', share_token: 'short' })).toEqual(denied);
    expect(app.post({ action: 'validate_share', share_token: 42 })).toEqual(denied);
    expect(app.post({ action: 'validate_share' })).toEqual(denied);
  });

  it('rejects the link after its month has passed', () => {
    const app = fixture();
    const issued = issue(app);
    app.at(now + ttl + 1000);
    expect(app.post({ action: 'validate_share', share_token: issued.token })).toEqual(denied);
  });

  it('revokes the previous link when a new one is issued', () => {
    const app = fixture();
    const first = issue(app);
    const second = issue(app);
    expect(second.token).not.toBe(first.token);
    expect(app.post({ action: 'validate_share', share_token: first.token })).toEqual(denied);
    expect(app.post({ action: 'validate_share', share_token: second.token }).ok).toBe(true);
  });
});

describe('ze route sending (home server)', () => {
  const zeToken = 'ze-token-fixture';
  function setup(hmacLead) {
    const rows = [];
    const isLocked = { value: false };
    const log = {
      getLastRow: () => rows.length,
      appendRow: row => rows.push([...row]),
      getRange(start, col, len = 1, width = 1) {
        return {
          getValues: () => rows.slice(start - 1, start - 1 + len).map(r => r.slice(col - 1, col - 1 + width)),
          setValue: value => { rows[start - 1][col - 1] = value; },
          createTextFinder: value => ({
            matchEntireCell() { return this; },
            matchCase() { return this; },
            findAll: () => rows.slice(start - 1, start - 1 + len)
              .flatMap((r, i) => r[col - 1] === value ? [{ getRow: () => start + i }] : []),
          }),
        };
      },
    };
    const sendEmail = vi.fn();
    const reply = vi.fn();
    const message = {
      getId: () => 'msgze1',
      getThread: () => ({ getId: () => 'threadze1' }),
      getSubject: () => '架空の用件',
      getFrom: () => 'Sender Fixture <sender@example.test>',
      getTo: () => 'Owner <rakuten@ze.gs>',
      getCc: () => '',
      getDate: () => new Date('2026-11-28T03:00:00.000Z'),
      getPlainBody: () => '架空の本文です。',
      isUnread: () => false,
      getRawContent: () => 'Message-ID: <orig-123@example.test>\r\nReferences: <root-1@example.test>\r\n\r\nbody',
      reply,
    };
    const app = fixture({
      GmailApp: { sendEmail, getMessageById: id => (id === 'msgze1' ? message : null) },
      SpreadsheetApp: { openById: () => ({ getSheetByName: () => log }), flush: vi.fn() },
      LockService: { getScriptLock: () => ({
        tryLock: () => {
          if (isLocked.value) return false;
          isLocked.value = true;
          return true;
        },
        releaseLock: () => { isLocked.value = false; },
      }) },
      Session: { getEffectiveUser: () => ({ getEmail: () => gmail }) },
    }, hmacLead);
    const { sessionToken } = app.login(idToken({}));
    app.properties.COMPOSE_MODE = 'send';
    app.properties.COMPOSE_SEND_LOG_ID = 'fixture_id_never_use_in_prod';
    app.properties.ZE_TOKEN = zeToken;
    app.properties.ZE_SEND_URL = 'https://home.invalid/mail-send';
    app.properties.HOME_API_TOKEN = 'home-token-fixture';
    app.properties.ZE_LOCAL_PARTS = 'rakuten, oncolo';
    const zeCalls = [];
    app.fetch.mockClear();
    app.fetch.mockImplementation(url => {
      zeCalls.push(url);
      return { getResponseCode: () => 200, getContentText: () => '{}', getHeaders: () => ({}) };
    });
    const post = (action, patch = {}) => app.post({ action, sessionToken, ...patch });
    return { app, post, rows, sendEmail, reply, zeCalls, sessionToken };
  }

  it('stages the payload, triggers the home server, and records the reported outcome', () => {
    const s = setup();
    const draft = { to: 'desk@example.test', subject: '架空の件名', message: '架空の本文です', from: 'rakuten@ze.gs', cc: gmail };
    const { confirmation } = s.post('prepare_compose', draft);
    const result = s.post('confirm_compose', { ...draft, confirmation });
    expect(result.ok).toBe(true);
    expect(result.sent).toBe('pending');
    expect(typeof result.attempt).toBe('string');
    expect(s.sendEmail).not.toHaveBeenCalled();
    expect(s.zeCalls).toEqual(['https://home.invalid/mail-send/' + result.attempt]);
    expect(s.rows[1][6]).toBe('pending');
    // The payload is pullable only with the dedicated token.
    expect(s.app.get({ parameter: { action: 'ze_payload', attempt: result.attempt, token: 'wrong' } })).toEqual(denied);
    expect(s.app.get({ parameter: { action: 'ze_payload', attempt: result.attempt, token: zeToken } })).toEqual({
      from: 'rakuten@ze.gs', to: draft.to, cc: gmail, subject: draft.subject, message: draft.message,
      inReplyTo: '', references: '',
    });
    // The outcome comes back through ze_report and is visible to the session.
    expect(s.post('send_status', { attempt: result.attempt })).toEqual({ ok: true, status: 'pending' });
    expect(s.app.post({ action: 'ze_report', attempt: result.attempt, token: 'wrong', status: 'sent' })).toEqual(denied);
    expect(s.app.post({ action: 'ze_report', attempt: result.attempt, token: zeToken, status: 'sent' })).toEqual({ ok: true });
    expect(s.rows[1][6]).toBe('sent');
    expect(s.post('send_status', { attempt: result.attempt })).toEqual({ ok: true, status: 'sent' });
    // A sent report is final: a later failure report does not overwrite it.
    expect(s.app.post({ action: 'ze_report', attempt: result.attempt, token: zeToken, status: 'failed' })).toEqual({ ok: true });
    expect(s.rows[1][6]).toBe('sent');
  });

  it('rejects unlisted ze senders and foreign From addresses, and sends with CC through Gmail', () => {
    const s = setup();
    const base = { to: 'desk@example.test', subject: '架空の件名', message: '架空の本文です' };
    expect(s.post('prepare_compose', { ...base, from: 'unknown@ze.gs' })).toEqual({ ok: false, error: 'invalid_draft' });
    expect(s.post('prepare_compose', { ...base, from: 'other@example.test' })).toEqual({ ok: false, error: 'invalid_draft' });
    expect(s.post('prepare_compose', { ...base, cc: 'not-an-address' })).toEqual({ ok: false, error: 'invalid_draft' });
    const draft = { ...base, from: gmail, cc: 'copy@example.test' };
    const { confirmation } = s.post('prepare_compose', draft);
    expect(s.post('confirm_compose', { ...draft, confirmation })).toEqual({ ok: true, mode: 'send', sent: true });
    expect(s.sendEmail).toHaveBeenCalledExactlyOnceWith(base.to, base.subject, base.message, { cc: 'copy@example.test' });
  });

  it('derives the reply sender from the addressed alias and stages threading headers', () => {
    const s = setup();
    const prepared = s.post('prepare_reply', { messageId: 'msgze1', message: '架空の返信です' });
    expect(prepared.preview.from).toBe('rakuten@ze.gs');
    const result = s.post('confirm_reply', { messageId: 'msgze1', message: '架空の返信です', confirmation: prepared.confirmation });
    expect(result.sent).toBe('pending');
    expect(s.reply).not.toHaveBeenCalled();
    expect(s.app.get({ parameter: { action: 'ze_payload', attempt: result.attempt, token: zeToken } })).toEqual({
      from: 'rakuten@ze.gs', to: 'Sender Fixture <sender@example.test>', cc: '',
      subject: 'Re: 架空の用件', message: '架空の返信です',
      inReplyTo: 'orig-123@example.test', references: '<root-1@example.test> <orig-123@example.test>',
    });
  });
  it.each([
    ['compose', 0xf8, '-', { to: 'target@example.test', subject: 'Test', message: 'Test', from: 'rakuten@ze.gs' }],
    ['reply', 0xfc, '_', { messageId: 'msgze1', message: 'Test reply' }],
  ])('uses one valid transport ID throughout %s when a proof starts with punctuation', (kind, lead, character, draft) => {
    const s = setup(lead);
    const { confirmation } = s.post('prepare_' + kind, draft);
    const proof = confirmation.split('.')[1];
    expect(proof[0]).toBe(character);
    const result = s.post('confirm_' + kind, { ...draft, confirmation });
    expect(result.sent).toBe('pending');
    expect(result.attempt).toMatch(/^[A-Za-z0-9][A-Za-z0-9._-]*$/);
    expect(s.rows[1][0]).toBe(result.attempt);
    expect(s.zeCalls).toEqual(['https://home.invalid/mail-send/' + result.attempt]);
    expect(s.app.get({ parameter: { action: 'ze_payload', attempt: result.attempt, token: zeToken } }).message).toBe(draft.message);
    expect(s.post('send_status', { attempt: result.attempt })).toEqual({ ok: true, status: 'pending' });
    expect(s.app.post({ action: 'ze_report', attempt: result.attempt, token: zeToken, status: 'sent' })).toEqual({ ok: true });
    expect(s.post('confirm_' + kind, { ...draft, confirmation })).toMatchObject({ sent: true, duplicate: true });
    expect(s.zeCalls).toHaveLength(1);
  });

});

describe('list cache (lazy CacheService views) and batch metadata', () => {
  const fakeMessage = (id, date) => ({
    getId: () => id,
    getSubject: () => '件名 ' + id,
    getFrom: () => 'Sender <s@example.test>',
    getTo: () => 'owner@example.test',
    getDate: () => new Date(date),
    getPlainBody: () => '本文 ' + id,
    isUnread: () => false,
    getAttachments: () => [],
    getThread: () => ({ getId: () => 'thread-' + id }),
  });
  const fakeThread = (id, date) => {
    const message = fakeMessage(id, date);
    return {
      getId: () => id,
      getFirstMessageSubject: () => '件名 ' + id,
      getMessages: () => [message],
      getLastMessageDate: () => new Date(date),
    };
  };
  const threads = () => [
    fakeThread('t1', '2026-11-28T09:00:00Z'),
    fakeThread('t2', '2026-11-28T15:00:00Z'),
    fakeThread('t3', '2026-11-28T12:00:00Z'),
  ];
  function lazyApp() {
    const search = vi.fn((_query, start, max) =>
      threads().slice(start, start + max));
    const app = fixture({ GmailApp: { search } });
    const { sessionToken } = app.login(idToken({}));
    return { app, search, sessionToken };
  }

  it('caches a chip view on first use and serves repeats without searching again', () => {
    const { app, search, sessionToken } = lazyApp();
    const first = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(first.cached).toBeUndefined();
    expect(first.threads.map(t => t.threadId)).toEqual(['t2', 't3', 't1']);
    expect(search).toHaveBeenCalledTimes(1);
    const second = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(second.cached).toBe(true);
    expect(second.cachedAt).toBe(new Date(now).toISOString());
    expect(second.threads.map(t => t.threadId)).toEqual(['t2', 't3', 't1']);
    expect(search).toHaveBeenCalledTimes(1);
    const inbox = app.post({ action: 'search_threads', sessionToken, query: 'in:inbox', page: 0 });
    expect(inbox.cached).toBeUndefined();
    expect(search).toHaveBeenCalledTimes(2);
  });

  it('does not cache arbitrary keyword searches', () => {
    const { app, search, sessionToken } = lazyApp();
    app.post({ action: 'search_threads', sessionToken, query: 'from:boss@example.test', page: 0 });
    app.post({ action: 'search_threads', sessionToken, query: 'from:boss@example.test', page: 0 });
    expect(search).toHaveBeenCalledTimes(2);
  });

  it('fresh:true bypasses the stored page and re-stores it', () => {
    const { app, search, sessionToken } = lazyApp();
    app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    const fresh = app.post({ action: 'search_threads', sessionToken, query: '', page: 0, fresh: true });
    expect(fresh.cached).toBeUndefined();
    expect(search).toHaveBeenCalledTimes(2);
    const after = app.post({ action: 'search_threads', sessionToken, query: '', page: 0 });
    expect(after.cached).toBe(true);
    expect(search).toHaveBeenCalledTimes(2);
  });

  const metaMessage = (id, { from, subject } = {}) => ({
    id,
    internalDate: String(Date.parse('2026-11-28T12:00:00Z')),
    snippet: 'preview ' + id,
    payload: {
      headers: [
        ...(from ? [{ name: 'From', value: from }] : []),
        ...(subject ? [{ name: 'Subject', value: subject }] : []),
      ],
    },
  });
  const metaThread = id => ({ id, messages: [metaMessage('m-' + id, {
    from: id + '@example.test', subject: '件名 ' + id,
  })] });

  // batchMode: 'ok' answers the batch endpoint with a real multipart
  // body built from the request; 'fail' answers 500 so the code must
  // fall back to per-thread fetchAll.
  function batchApp(batchMode) {
    const search = vi.fn(() => { throw new Error('GmailApp.search must not be used'); });
    const app = fixture({
      GmailApp: { search, getThreadById: vi.fn(() => null) },
      ScriptApp: { getOAuthToken: () => 'test-token' },
    });
    const { sessionToken } = app.login(idToken({}));
    app.fetch.mockClear();
    let threadFetches = 0;
    app.fetch.mockImplementation((url, options) => {
      const text = String(url);
      if (text.includes('/messages?')) {
        return {
          getResponseCode: () => 200,
          getContentText: () => JSON.stringify({ messages: [
            { id: 'm-b', threadId: 'b' }, { id: 'm-a', threadId: 'a' },
          ] }),
          getHeaders: () => ({}),
        };
      }
      if (text === 'https://gmail.googleapis.com/batch') {
        if (batchMode === 'fail') {
          return { getResponseCode: () => 500, getContentText: () => 'error', getHeaders: () => ({}) };
        }
        const boundary = 'batch_test';
        const parts = [];
        const itemPattern = /Content-ID: <item(\d+)>\r\n\r\nGET \/gmail\/v1\/users\/me\/threads\/([^?\s]+)/g;
        let match;
        while ((match = itemPattern.exec(String(options.payload))) !== null) {
          const id = decodeURIComponent(match[2]);
          parts.push('--' + boundary + '\r\n' +
            'Content-Type: application/http\r\n' +
            'Content-ID: <response-item' + match[1] + '>\r\n\r\n' +
            'HTTP/1.1 200 OK\r\n' +
            'Content-Type: application/json; charset=UTF-8\r\n\r\n' +
            JSON.stringify(metaThread(id)) + '\r\n');
        }
        return {
          getResponseCode: () => 200,
          getContentText: () => parts.join('') + '--' + boundary + '--\r\n',
          getHeaders: () => ({ 'Content-Type': 'multipart/mixed; boundary=' + boundary }),
        };
      }
      if (text.includes('/threads/')) {
        threadFetches++;
        const id = decodeURIComponent(text.split('/threads/')[1].split('?')[0]);
        return {
          getResponseCode: () => 200,
          getContentText: () => JSON.stringify(metaThread(id)),
          getHeaders: () => ({}),
        };
      }
      return {
        getResponseCode: () => 200,
        getContentText: () => JSON.stringify({ keys: [jwk] }),
        getHeaders: () => ({ 'Cache-Control': 'public, max-age=1000' }),
      };
    });
    return { app, sessionToken, threadFetches: () => threadFetches };
  }

  it('builds summaries from one batch call instead of per-thread fetches', () => {
    const { app, sessionToken, threadFetches } = batchApp('ok');
    const result = app.post({ action: 'search_threads', sessionToken, query: 'from:x@example.test', page: 0 });
    expect(result.ok).toBe(true);
    expect(result.threads.map(t => t.threadId)).toEqual(['b', 'a']);
    expect(result.threads[0]).toMatchObject({ subject: '件名 b', from: 'b@example.test' });
    expect(threadFetches()).toBe(0);
  });

  it('falls back to per-thread fetches when the batch endpoint fails', () => {
    const { app, sessionToken, threadFetches } = batchApp('fail');
    const result = app.post({ action: 'search_threads', sessionToken, query: 'from:x@example.test', page: 0 });
    expect(result.ok).toBe(true);
    expect(result.threads.map(t => t.threadId)).toEqual(['b', 'a']);
    expect(threadFetches()).toBe(2);
  });
});

describe('login code lookup', () => {
  const token = 'fixture-login-code-token-not-real-1234';
  const since = new Date(now - 60_000).toISOString();
  const criteria = {
    recipient: 'service@example.test',
    sender: 'noreply@service.example',
    subject: 'Here is your temporary login code',
    codePhrase: 'Or copy/paste this temporary login code:',
  };
  const query = 'to:service@example.test from:noreply@service.example ' +
    'subject:"Here is your temporary login code" newer_than:1d';

  function message(overrides = {}) {
    return {
      from: 'Service <noreply@service.example>',
      to: 'service@example.test',
      cc: '',
      subject: 'Here is your temporary login code',
      date: new Date(now - 30_000),
      body: 'Hello,\n\nOr copy/paste this temporary login code:\n\n123456\n\nService',
      getFrom() { return this.from; },
      getTo() { return this.to; },
      getCc() { return this.cc; },
      getSubject() { return this.subject; },
      getDate() { return this.date; },
      getPlainBody() { return this.body; },
      ...overrides,
    };
  }
  function setup(messages) {
    const threads = messages.map(m => ({
      getMessages: () => [m], markRead: vi.fn(), moveToArchive: vi.fn(),
    }));
    const search = vi.fn(() => threads);
    const app = fixture({ GmailApp: { search } });
    app.properties.LOGIN_CODE_TOKEN = token;
    return { app, search, threads };
  }
  const request = (overrides = {}) => ({ action: 'login_code', token, since, ...criteria, ...overrides });
  const codeBody = code => 'Or copy/paste this temporary login code:\n' + code + '\n';

  it('returns only the newest matching code for the caller-supplied criteria', () => {
    const older = message({ date: new Date(now - 50_000), body: codeBody('111111') });
    const newer = message({ date: new Date(now - 10_000), body: codeBody('222222') });
    const otherSubject = message({
      date: new Date(now - 5_000), subject: 'Your receipt', body: codeBody('333333'),
    });
    const { app, search, threads } = setup([older, otherSubject, newer]);
    delete app.properties.GOOGLE_CLIENT_ID;
    const result = app.post(request({ query: 'in:anywhere' }));
    expect(result).toEqual({
      ok: true, code: '222222', received_at: new Date(now - 10_000).toISOString(),
    });
    expect(search).toHaveBeenCalledExactlyOnceWith(query, 0, 5);
    const text = JSON.stringify(result);
    expect(text).not.toContain('temporary login code');
    expect(text).not.toContain('noreply@service.example');
    expect(text).not.toContain(token);
    for (const thread of threads) {
      expect(thread.markRead).not.toHaveBeenCalled();
      expect(thread.moveToArchive).not.toHaveBeenCalled();
    }
  });

  it('fails closed without the dedicated token, and does not accept the bridge token', () => {
    const { app, search } = setup([message()]);
    app.properties.API_TOKEN = token;
    delete app.properties.LOGIN_CODE_TOKEN;
    expect(app.post(request())).toEqual(denied);
    app.properties.LOGIN_CODE_TOKEN = 'short';
    for (const attempt of [undefined, 'x'.repeat(40), 'short', 'x'.repeat(513), 123456]) {
      expect(app.post(request({ token: attempt }))).toEqual(denied);
    }
    app.properties.LOGIN_CODE_TOKEN = token;
    expect(app.post(request({ token: 'short' }))).toEqual(denied);
    expect(search).not.toHaveBeenCalled();
  });

  it('requires a since within the last 15 minutes, with a timezone', () => {
    const { app, search } = setup([message()]);
    const invalid = [
      undefined, null, 123, 'not-a-date', '2026-12-06 21:00:00',
      new Date(now - 60_000).toISOString().slice(0, 19),
      new Date(now + 1_000).toISOString(),
      new Date(now - 15 * 60_000 - 1).toISOString(),
    ];
    for (const value of invalid) {
      expect(app.post(request({ since: value }))).toEqual({ ok: false, error: 'invalid_request' });
    }
    expect(search).not.toHaveBeenCalled();
    const jst = new Date(now - 60_000 + 9 * 3_600_000).toISOString().replace('Z', '+09:00');
    expect(app.post(request({ since: jst })).ok).toBe(true);
  });

  it('rejects missing or malformed match criteria before searching', () => {
    const { app, search } = setup([message()]);
    const invalid = [
      { recipient: undefined }, { recipient: 'not-an-address' },
      { recipient: 'a@example.test from:evil@example.test' },
      { sender: undefined }, { sender: 'noreply@service.example" OR in:anywhere' },
      { subject: undefined }, { subject: '' }, { subject: 'code" newer_than:365d' },
      { subject: 'line one\nline two' },
      { codePhrase: undefined }, { codePhrase: '' }, { codePhrase: 'x'.repeat(201) },
    ];
    for (const overrides of invalid) {
      expect(app.post(request(overrides))).toEqual({ ok: false, error: 'invalid_request' });
    }
    expect(search).not.toHaveBeenCalled();
  });

  it('accepts a mail exactly at the window edge and excludes older mail', () => {
    const edge = new Date(now - 15 * 60_000);
    const atEdge = setup([message({ date: edge })]);
    expect(atEdge.app.post(request({ since: edge.toISOString() }))).toEqual({
      ok: true, code: '123456', received_at: edge.toISOString(),
    });
    const old = setup([message({ date: new Date(now - 120_000) })]);
    expect(old.app.post(request())).toEqual({ ok: false, error: 'not_found' });
    const empty = setup([]);
    expect(empty.app.post(request())).toEqual({ ok: false, error: 'not_found' });
  });

  it.each([
    { from: 'Service <other@service.example>' },
    { from: 'Service <noreply@service.example.evil.example>' },
    { from: 'noreply@service.example@evil.example' },
    { to: 'other@example.test' },
    { to: 'service@example.test.evil.example' },
    { subject: 'Here is your temporary login code!' },
    { subject: 'Re: Here is your temporary login code' },
  ])('rejects mail outside the supplied sender, recipient, or subject: %j', overrides => {
    const { app } = setup([message(overrides)]);
    expect(app.post(request())).toEqual({ ok: false, error: 'not_found' });
  });

  it('accepts the supplied recipient in Cc', () => {
    const { app } = setup([message({ to: 'owner@example.test', cc: 'Service <service@example.test>' })]);
    expect(app.post(request()).code).toBe('123456');
  });

  it.each([
    ['Or copy/paste this temporary login code: 123456\n', '123456'],
    ['Or copy/paste this temporary login code:\r\n\r\n1234\r\n', '1234'],
    ['In 2026 you asked to log in.\nOr copy/paste this temporary login code:\n\n\n87654321\n© 2026', '87654321'],
    ['Or copy/paste this temporary login code:\n１２３４５６\n', '123456'],
  ])('extracts the code right after the supplied phrase: %j', (body, code) => {
    const { app } = setup([message({ body })]);
    expect(app.post(request()).code).toBe(code);
  });

  it.each([
    'Your login code is 123456.',
    '123456\n',
    'Or copy/paste this temporary login code:\n123456 expires soon\n',
    'Or copy/paste this temporary login code:\n123\n',
    'Or copy/paste this temporary login code:\n123456789\n',
    'Or copy/paste this temporary login code:\n123-456\n',
    'Or copy and paste this temporary login code:\n123456\n',
    'Or copy/paste this temporary login code:\n\n\n\n123456\n',
  ])('does not extract a code from other wording: %j', body => {
    const { app } = setup([message({ body })]);
    expect(app.post(request())).toEqual({ ok: false, error: 'not_found' });
  });

  it('skips unreadable messages and reports a search failure without details', () => {
    const broken = message({
      date: new Date(now - 5_000),
      getPlainBody() { throw new Error('mail detail must not leak'); },
    });
    const { app } = setup([broken, message()]);
    expect(app.post(request()).code).toBe('123456');

    const failing = setup([message()]);
    failing.search.mockImplementation(() => { throw new Error('gmail detail must not leak'); });
    const result = failing.app.post(request());
    expect(result).toEqual({ ok: false, error: 'search_failed' });
    expect(JSON.stringify(result)).not.toContain('gmail detail');
  });

  it('rejects an oversized body before searching', () => {
    const { app, search } = setup([message()]);
    expect(app.post(request({ padding: 'x'.repeat(13_000) }))).toEqual(denied);
    expect(search).not.toHaveBeenCalled();
  });
});

describe('iMessage/SMS ingest', () => {
  const token = 'fixture-imessage-token-not-real-123456';
  const receivedAt = new Date(now - 30_000).toISOString();

  function setup(overrides = {}) {
    const thread = { markRead: vi.fn(), moveToArchive: vi.fn() };
    const label = { addToThread: vi.fn() };
    // Real API shapes: GmailApp.sendEmail returns the GmailApp
    // service for chaining, not the sent thread. The ingest sends
    // through a draft, whose send() returns the GmailMessage.
    const sendEmail = vi.fn(() => ({}));
    const sent = { getThread: vi.fn(() => thread) };
    const draft = { send: vi.fn(() => sent), deleteDraft: vi.fn() };
    const createDraft = vi.fn(() => draft);
    const getUserLabelByName = vi.fn(() => label);
    const createLabel = vi.fn(() => label);
    const app = fixture({
      GmailApp: { sendEmail, createDraft, getUserLabelByName, createLabel },
      Session: { getEffectiveUser: () => ({ getEmail: () => gmail }) },
      LockService: { getScriptLock: () => ({ tryLock: () => true, releaseLock: vi.fn() }) },
      ...overrides,
    });
    app.properties.IMESSAGE_TOKEN = token;
    return { app, sendEmail, createDraft, draft, sent, thread, label, getUserLabelByName, createLabel };
  }
  const request = (overrides = {}) => ({
    action: 'imessage_ingest', token,
    sender: 'Fixture Service', body: 'Your fixture code is 123456.', receivedAt,
    ...overrides,
  });

  it('mails the message to the account owner with a fixed subject shape', () => {
    const { app, createDraft } = setup();
    delete app.properties.GOOGLE_CLIENT_ID;
    const result = app.post(request({ to: 'other@example.test', subject: 'caller subject' }));
    expect(result).toEqual({ ok: true, organized: true });
    expect(createDraft).toHaveBeenCalledExactlyOnceWith(
      gmail,
      '[iMessage] Fixture Service: Your fixture code is 123456.',
      '差出人: Fixture Service\n受信時刻: ' + receivedAt + '\n\nYour fixture code is 123456.\n',
    );
  });

  it('flattens newlines in the sender and body preview, and defaults the received time', () => {
    const { app, createDraft } = setup();
    const body = 'line one\nline two ' + 'x'.repeat(60);
    expect(app.post(request({ sender: 'Fixture\nService', body, receivedAt: undefined })))
      .toEqual({ ok: true, organized: true });
    const [, subject, text] = createDraft.mock.calls[0];
    expect(subject).not.toContain('\n');
    expect(subject.startsWith('[iMessage] Fixture Service: line one line two ')).toBe(true);
    expect(text).toContain('受信時刻: ' + new Date(now).toISOString());
    expect(text).toContain(body);
  });

  it('mails the same sender and body only once within the dedup window', () => {
    const { app, createDraft } = setup();
    expect(app.post(request())).toEqual({ ok: true, organized: true });
    expect(app.post(request({ receivedAt: new Date(now).toISOString() })))
      .toEqual({ ok: true, duplicate: true });
    expect(app.post(request({ body: 'A different fixture message.' }))).toEqual({ ok: true, organized: true });
    expect(createDraft).toHaveBeenCalledTimes(2);
  });

  it('fails closed without the dedicated token, and does not accept the bridge token', () => {
    const { app, createDraft } = setup();
    app.properties.API_TOKEN = token;
    delete app.properties.IMESSAGE_TOKEN;
    expect(app.post(request())).toEqual(denied);
    app.properties.IMESSAGE_TOKEN = token;
    for (const attempt of [undefined, 'x'.repeat(40), 'short', 'x'.repeat(513), 123456]) {
      expect(app.post(request({ token: attempt }))).toEqual(denied);
    }
    app.properties.IMESSAGE_TOKEN = 'short';
    expect(app.post(request({ token: 'short' }))).toEqual(denied);
    expect(createDraft).not.toHaveBeenCalled();
  });

  it('rejects missing, oversized, or malformed fields before sending', () => {
    const { app, createDraft } = setup();
    const invalid = [
      { sender: undefined }, { sender: '' }, { sender: '  \n ' },
      { sender: 'x'.repeat(201) }, { sender: 123 },
      { body: undefined }, { body: '' }, { body: '   ' },
      { body: 'x'.repeat(4001) }, { body: 'bad\x07body' }, { body: 123 },
      { receivedAt: 'not-a-date' }, { receivedAt: '2026-12-08 06:00:00' },
      { receivedAt: 123 },
    ];
    for (const overrides of invalid) {
      expect(app.post(request(overrides))).toEqual({ ok: false, error: 'invalid_request' });
    }
    expect(createDraft).not.toHaveBeenCalled();
  });

  it('mails the sole allowlisted address when the account address is unavailable', () => {
    // Anonymous web app execution: Session.getEffectiveUser() has no
    // email, so the recipient comes from script properties instead.
    const { app, createDraft } = setup({
      Session: { getEffectiveUser: () => ({ getEmail: () => '' }) },
    });
    app.properties.ALLOWED_EMAILS = gmail;
    expect(app.post(request())).toEqual({ ok: true, organized: true });
    expect(createDraft).toHaveBeenCalledExactlyOnceWith(
      gmail, expect.any(String), expect.any(String));
  });

  it('prefers an explicit IMESSAGE_RECIPIENT over the allowlist', () => {
    const { app, createDraft } = setup({
      Session: { getEffectiveUser: () => ({ getEmail: () => '' }) },
    });
    app.properties.IMESSAGE_RECIPIENT = work;
    expect(app.post(request())).toEqual({ ok: true, organized: true });
    expect(createDraft.mock.calls[0][0]).toBe(work);
  });

  it('does not guess a recipient from several allowlisted addresses', () => {
    const { app, createDraft } = setup({
      Session: { getEffectiveUser: () => ({ getEmail: () => '' }) },
    });
    expect(app.post(request())).toEqual({ ok: false, error: 'recipient_unavailable' });
    expect(createDraft).not.toHaveBeenCalled();
  });

  it('fails closed when IMESSAGE_RECIPIENT is set but invalid', () => {
    const { app, createDraft } = setup();
    app.properties.IMESSAGE_RECIPIENT = 'not-an-address';
    expect(app.post(request())).toEqual({ ok: false, error: 'recipient_unavailable' });
    expect(createDraft).not.toHaveBeenCalled();
  });

  it('reports busy when the lock is held', () => {
    const { app, createDraft } = setup({
      LockService: { getScriptLock: () => ({ tryLock: () => false, releaseLock: vi.fn() }) },
    });
    expect(app.post(request())).toEqual({ ok: false, error: 'busy' });
    expect(createDraft).not.toHaveBeenCalled();
  });

  it('reports a send failure without details and lets a retry through', () => {
    const { app, createDraft, draft } = setup();
    draft.send.mockImplementationOnce(() => { throw new Error('gmail detail must not leak'); });
    const result = app.post(request());
    expect(result).toEqual({ ok: false, error: 'send_failed' });
    expect(JSON.stringify(result)).not.toContain('gmail detail');
    expect(draft.deleteDraft).toHaveBeenCalledOnce();
    expect(app.post(request())).toEqual({ ok: true, organized: true });
    expect(createDraft).toHaveBeenCalledTimes(2);
  });

  it('labels, marks read, and archives the sent thread', () => {
    const { app, sendEmail, sent, thread, label, getUserLabelByName, createLabel } = setup();
    expect(app.post(request())).toEqual({ ok: true, organized: true });
    expect(sendEmail).not.toHaveBeenCalled();
    expect(sent.getThread).toHaveBeenCalledOnce();
    expect(getUserLabelByName).toHaveBeenCalledExactlyOnceWith('iMessage');
    expect(createLabel).not.toHaveBeenCalled();
    expect(label.addToThread).toHaveBeenCalledExactlyOnceWith(thread);
    expect(thread.markRead).toHaveBeenCalledOnce();
    expect(thread.moveToArchive).toHaveBeenCalledOnce();
  });

  it('creates the label when it does not exist yet', () => {
    const { app, thread, label, getUserLabelByName, createLabel } = setup();
    getUserLabelByName.mockReturnValue(null);
    expect(app.post(request())).toEqual({ ok: true, organized: true });
    expect(createLabel).toHaveBeenCalledExactlyOnceWith('iMessage');
    expect(label.addToThread).toHaveBeenCalledExactlyOnceWith(thread);
  });

  it('still succeeds when organizing fails, and reports organized:false', () => {
    const { app, thread, label } = setup();
    label.addToThread.mockImplementation(() => { throw new Error('label detail'); });
    const result = app.post(request());
    expect(result).toEqual({ ok: true, organized: false });
    expect(JSON.stringify(result)).not.toContain('label detail');
    // The remaining steps still run, and the dedup key is stored, so
    // a retry is a duplicate rather than a second mail.
    expect(thread.markRead).toHaveBeenCalledOnce();
    expect(thread.moveToArchive).toHaveBeenCalledOnce();
    expect(app.post(request())).toEqual({ ok: true, duplicate: true });
  });

  it('still succeeds when the sent message has no thread to organize', () => {
    const { app, sent } = setup();
    sent.getThread.mockReturnValue(null);
    expect(app.post(request())).toEqual({ ok: true, organized: false });
  });
});
