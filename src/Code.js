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

function doGet() {
  return authOutput({ ok: false });
}

function doPost(event) {
  try {
    const text = event?.postData?.contents;
    const mime = event?.postData?.type?.split(';')[0].trim().toLowerCase();
    if (typeof text !== 'string' || text.length > MAX_AUTH_BODY_LENGTH ||
        !['text/plain', 'application/json'].includes(mime)) return authOutput({ ok: false });

    const body = JSON.parse(text);
    if (body?.action !== 'exchange_session' && body?.action !== 'validate_session') {
      return authOutput({ ok: false });
    }
    const settings = authSettings();
    if (!settings) return authOutput({ ok: false });

    const now = Date.now();
    if (body.action === 'exchange_session') {
      const identity = verifyGoogleIdentity(body.idToken, settings, now);
      if (identity) return authOutput({ ok: true, ...issueSession(identity, settings.secret, now) });
    } else {
      const session = validateSession(body.sessionToken, settings, now);
      if (session) return authOutput({ ok: true, expiresAt: session.expiresAt });
    }
  } catch {
    // Do not log credentials, token payloads, or upstream response details.
  }
  return authOutput({ ok: false });
}
