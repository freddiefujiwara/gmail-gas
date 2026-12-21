import { describe, expect, it, vi } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, copyFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createContext, runInContext } from 'node:vm';
import { createHash, createHmac, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { build } from '../build.js';

// UrlFetch consumption metering: daily counts in script properties
// under urlfetch_count_YYYY-MM-DD (Pacific Time), read back through
// the session-authenticated urlfetch_stats action.

const now = 1795900000000;
const client = 'test-client';
const gmail = 'owner-fixture@gmail.com';
const secret = 'fixture-only-secret-not-for-deployment-14';
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'fixture-key', use: 'sig', alg: 'RS256' };
const enc = value => Buffer.from(JSON.stringify(value)).toString('base64url');

function idToken() {
  const payload = enc({ alg: 'RS256', kid: jwk.kid }) + '.' + enc({
    aud: client, iss: 'https://accounts.google.com', sub: 'fixture-sub', email: gmail,
    email_verified: true, iat: now / 1000 - 60, exp: now / 1000 + 60,
  });
  return payload + '.' + sign('RSA-SHA256', Buffer.from(payload), privateKey).toString('base64url');
}

const dir = mkdtempSync(join(tmpdir(), 'gmail-urlfetch-meter-'));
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

const pacificDate = ms => {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/Los_Angeles', year: 'numeric', month: '2-digit', day: '2-digit',
  }).formatToParts(new Date(ms));
  const byType = Object.fromEntries(parts.map(part => [part.type, part.value]));
  return `${byType.year}-${byType.month}-${byType.day}`;
};

function fixture(seed = {}) {
  const properties = {
    GOOGLE_CLIENT_ID: client, ALLOWED_EMAILS: gmail, SESSION_SECRET: secret, ...seed,
  };
  const fetch = vi.fn(() => ({
    getResponseCode: () => 200,
    getContentText: () => JSON.stringify({ keys: [jwk] }),
    getHeaders: () => ({ 'Cache-Control': 'public, max-age=1000' }),
  }));
  const fetchAll = vi.fn(requests => requests.map(() => ({ getResponseCode: () => 200 })));
  const cache = new Map();
  let currentNow = now;
  const context = createContext({
    Date: class extends Date { static now() { return currentNow; } },
    PropertiesService: { getScriptProperties: () => ({
      getProperty: key => properties[key] ?? null,
      setProperty: (key, value) => { properties[key] = String(value); },
      setProperties: values => {
        for (const [key, value] of Object.entries(values)) properties[key] = String(value);
      },
      deleteProperty: key => { delete properties[key]; },
      getProperties: () => ({ ...properties }),
    }) },
    CacheService: { getScriptCache: () => ({
      get: key => cache.get(key) ?? null, put: (key, value) => cache.set(key, value),
    }) },
    UrlFetchApp: { fetch, fetchAll },
    ScriptApp: { getOAuthToken: () => 'fixture-oauth-token' },
    ContentService: {
      MimeType: { JSON: 'JSON', RSS: 'RSS' },
      createTextOutput: text => ({ setMimeType: mime => mime === 'JSON' ? JSON.parse(text) : { mime, text } }),
    },
    Utilities: {
      Charset: { UTF_8: 'UTF_8' },
      newBlob: bytes => ({ getDataAsString: () => Buffer.from(bytes).toString('utf8') }),
      base64DecodeWebSafe: value => Array.from(Buffer.from(value, 'base64url')),
      base64EncodeWebSafe: value => Buffer.from(value).toString('base64url'),
      base64Encode: value => Buffer.from(value).toString('base64'),
      computeHmacSha256Signature: (value, key) => [...createHmac('sha256', key).update(value).digest()],
      DigestAlgorithm: { SHA_256: 'SHA_256' },
      computeDigest: (algorithm, value) => [...createHash('sha256').update(String(value)).digest()],
      getUuid: randomUUID,
    },
  });
  for (const code of artifacts) runInContext(code, context);
  const post = body => context.doPost({
    postData: { type: 'text/plain;charset=UTF-8', contents: JSON.stringify(body) },
  });
  return { context, properties, fetch, fetchAll, post, advance: ms => { currentNow += ms; } };
}

describe('UrlFetch consumption metering', () => {
  it('counts the JWKS fetch on login, prunes old days, and serves stats to the session', () => {
    const today = pacificDate(now);
    const app = fixture({
      [`urlfetch_count_${today}`]: '41',
      'urlfetch_count_2020-01-01': '5',
    });
    const login = app.post({ action: 'exchange_session', idToken: idToken() });
    expect(login.ok).toBe(true);
    expect(app.fetch).toHaveBeenCalledTimes(1);
    expect(app.properties[`urlfetch_count_${today}`]).toBe('42');
    expect(app.properties['urlfetch_count_2020-01-01']).toBeUndefined();

    const stats = app.post({ action: 'urlfetch_stats', sessionToken: login.sessionToken });
    expect(stats).toEqual({ ok: true, counts: { [today]: 42 } });
  });

  it('rejects urlfetch_stats without a session', () => {
    const app = fixture({ 'urlfetch_count_2026-12-21': '12' });
    expect(app.post({ action: 'urlfetch_stats' })).toEqual({ ok: false });
    expect(app.post({ action: 'urlfetch_stats', sessionToken: 'bogus' })).toEqual({ ok: false });
  });

  it('counts fetchAll once per request (per-thread metadata fallback)', () => {
    const today = pacificDate(now);
    const app = fixture();
    const responses = app.context.fetchThreadMetadataEach(['thread-a', 'thread-b', 'thread-c']);
    expect(responses).toHaveLength(3);
    expect(app.fetchAll).toHaveBeenCalledTimes(1);
    expect(app.fetchAll.mock.calls[0][0]).toHaveLength(3);
    // Buffered in memory: no property write until a flush.
    expect(app.properties[`urlfetch_count_${today}`]).toBeUndefined();
    app.context.flushUrlFetchCount_();
    expect(app.properties[`urlfetch_count_${today}`]).toBe('3');
  });

  it('never breaks the fetch when metering fails', () => {
    const app = fixture();
    app.context.PropertiesService = {
      getScriptProperties: () => { throw new Error('properties down'); },
    };
    const responses = app.context.fetchThreadMetadataEach(['thread-a']);
    expect(responses).toHaveLength(1);
    expect(app.fetchAll).toHaveBeenCalledTimes(1);
  });
  it('flushes automatically at 50 pending and on the next fetch after 10 seconds', () => {
    const today = pacificDate(now);
    const app = fixture();
    app.context.fetchThreadMetadataEach(
      Array.from({ length: 49 }, (_, i) => `thread-${i}`));
    expect(app.properties[`urlfetch_count_${today}`]).toBeUndefined();
    app.context.fetchThreadMetadataEach(['thread-49']);
    expect(app.properties[`urlfetch_count_${today}`]).toBe('50');

    const later = fixture();
    later.context.fetchThreadMetadataEach(['thread-a']);
    later.advance(9999);
    later.context.fetchThreadMetadataEach(['thread-b']);
    expect(later.properties[`urlfetch_count_${today}`]).toBeUndefined();
    later.advance(1);
    later.context.fetchThreadMetadataEach(['thread-c']);
    expect(later.properties[`urlfetch_count_${today}`]).toBe('2');
    later.context.flushUrlFetchCount_();
    expect(later.properties[`urlfetch_count_${today}`]).toBe('3');
  });

  it('flushes pending counts at doPost exit and before stats are read', () => {
    const today = pacificDate(now);
    const app = fixture();
    app.context.fetchThreadMetadataEach(['thread-a', 'thread-b']);
    expect(app.properties[`urlfetch_count_${today}`]).toBeUndefined();
    const login = app.post({ action: 'exchange_session', idToken: idToken() });
    expect(login.ok).toBe(true);
    // 2 buffered + 1 JWKS fetch, flushed when doPost returned.
    expect(app.properties[`urlfetch_count_${today}`]).toBe('3');
    app.context.fetchThreadMetadataEach(['thread-c']);
    const stats = app.post({ action: 'urlfetch_stats', sessionToken: login.sessionToken });
    expect(stats).toEqual({ ok: true, counts: { [today]: 4 } });
  });
  it('rejects urlfetch_stats for a session exchanged from a share link', () => {
    const app = fixture();
    const login = app.post({ action: 'exchange_session', idToken: idToken() });
    expect(login.ok).toBe(true);
    const issued = app.post({ action: 'issue_share_link', sessionToken: login.sessionToken });
    expect(issued.ok).toBe(true);
    const shared = app.post({ action: 'validate_share', share_token: issued.token });
    expect(shared.ok).toBe(true);
    expect(app.post({ action: 'validate_session', sessionToken: shared.sessionToken }).ok)
      .toBe(true);
    expect(app.post({ action: 'urlfetch_stats', sessionToken: shared.sessionToken }))
      .toEqual({ ok: false });
    expect(app.post({ action: 'urlfetch_stats', sessionToken: login.sessionToken }).ok)
      .toBe(true);
  });
});
