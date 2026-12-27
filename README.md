# gmail-gas

This Google Apps Script project lets you use personal Gmail from a work phone that has only a browser and requires a work account for Google services.

- Write email at freddiefujiwara.com/gmail/.
- Read new mail as RSS in /reader.
- Give ai-gas an internal API to send and receive Gmail messages for conversations with Muse.
- Give a home-server caller a narrow internal API that returns only the newest emailed login code matching criteria the caller supplies.
- Receive iMessage/SMS messages that an iPhone Shortcuts automation matches, and mail them to the account owner.

The server checks the Google Sign-In ID token and matches the email address against the `ALLOWED_EMAILS` script property. It denies access to accounts outside the list.

## Build and deploy

- The production and staging scripts are each bound to a spreadsheet.
- `build.js` turns `src/Code.js` into `dist/Code.gs`. Use clasp to push the build.
- Node CI deploys to production on merges to main. Pushes to other branches deploy to staging.

## Set up and check sign-in

The first rollout covered Google Sign-In and session checks only. That step did not turn on mail access, RSS, or the internal API. The sections below explain how the mail features work.

- Set `GOOGLE_CLIENT_ID` in each environment's script properties. Use the Google OAuth web client ID for that environment's frontend. Do not put email addresses or secrets in the repository.
- `ALLOWED_EMAILS` is a list of full email addresses. Use commas, newlines, or spaces to separate them. For an address outside Gmail, the server also checks that the Google Workspace account is on the same domain.
- Use a different random `SESSION_SECRET` of at least 32 bytes in each environment. You can store it in Base64. Changing it ends all sessions in that environment. If you remove an account from the list, the next access check denies it.
- The server verifies the ID token locally with Google's public keys (RS256 signature; `tokeninfo` is never called). It also checks the issuer, client, expiry/not-before/issued-at times, and verified email address. Keys come from the `GOOGLE_JWKS_JSON` script property, then an embedded public-key snapshot (2026-12-28), then CacheService; UrlFetch is spent only for an unknown `kid` (key rotation), fetching the JWKS once and caching it back to `GOOGLE_JWKS_JSON`. It does not create a session if it cannot get the keys or the setup is incomplete, so a known key keeps sign-in working even while the UrlFetch quota is exhausted. `GOOGLE_JWKS_JSON` is managed by the app; no manual seeding is needed.

| API | JSON body | Success response |
| --- | --- | --- |
| POST | `{"action":"exchange_session","idToken":"…"}` | `{ok:true, sessionToken, expiresAt}` |
| POST | `{"action":"validate_session","sessionToken":"…"}` | `{ok:true, expiresAt}` |

The script returns only `{"ok":false}` for unauthenticated or invalid requests and unsupported actions. Apps Script Content Service redirects the request. Follow that redirect and check `ok` in the JSON rather than the HTTP status. When sending JSON from a browser, use `Content-Type: text/plain;charset=UTF-8`. Do not put tokens in URLs or logs.

Before merging a production change, check that anonymous users can reach the staging `/exec`, that only the listed work and personal accounts can sign in, and that unlisted accounts and invalid tokens are rejected.

## RSS: test mail and real mail

- GET `?o=rss&token=…` requires `RSS_TOKEN`. Keep the URL on the server and use Reader's standard private feed path. Do not add it to shared feeds, the fetch proxy, or logs.
- RSS includes the subject, sender, date, and body. Each item's GUID stays the same because it uses the Gmail message ID. The body cannot run as HTML. Item links open the /gmail/ detail view (`?m=<メッセージID>`), which requires sign-in.
- Set the `RSS_MODE` script property to enable RSS. The endpoint denies access if the property is not set.
  - `RSS_MODE=fixture` always returns the same two sample messages. It does not access Gmail.
  - `RSS_MODE=live` reads real mail. It only searches for and opens messages. It does not mark them as read or archive them.
    - `RSS_SCOPE` defaults to unread inbox mail (`in:inbox is:unread`). Set it to `inbox` to include the whole inbox.
    - `RSS_BODY` defaults to a 500-character preview. Set it to `full` for up to 4,000 characters.
    - The feed checks up to 20 threads and uses only the newest message in each. It skips messages it cannot read.

## Write and send mail

- Use `COMPOSE_MODE=preview` in staging to try the flow without sending or saving mail. The staging screen supports preview only.
- Sending is off by default. To turn it on, set `COMPOSE_MODE=send` and `COMPOSE_SEND_LOG_ID` to the audit sheet ID for that environment. The form lets the sender choose the recipient, as decided on November 29, 2026. The sender must sign in with an allowed account and confirm before sending (prepare/confirm). The send log helps prevent duplicate mail.
- After confirmation, you cannot change the mail. The app records that sending is in progress before it tries to send. Retrying the same confirmation, or submitting the same input again soon, does not send a duplicate. If the result is not known, the app does not retry on its own. Check Gmail's Sent folder. The audit log does not store the body.
- New mail and replies support `cc` (a comma-separated list of up to five addresses) and `from`. If `from` is the Gmail account's address, the app sends from Gmail. If it is a ze.gs address, the app sends through the home server. If you leave out `from` in a reply, the app uses a ze.gs address from the original message's recipients.

## Send through the home server

If you pick a ze.gs sender address, the app gives the message to a send command on the home server instead of using GmailApp.

1. On confirmation, the app puts the sender, recipients, CC, subject, body, and thread headers in the script cache under attempt_id (the send log's attempt ID). It then calls the server's command URL.
2. The server gets the message with `GET ?action=ze_payload&attempt=<id>&token=<専用トークン>` and sends it.
3. The server reports the result with `ze_report` (POST, `{attempt, token, status: 'sent'|'failed'}`). The report sets the final send status. The frontend checks it with `send_status`, which needs a session. If there is no report, the status stays `pending` and the app does not retry.

Set these script properties. Without this setup, the send result through ze is unknown. The app does not switch to Gmail on its own.

- `ZE_TOKEN`: the token for both ze_payload and ze_report.
- `ZE_SEND_URL`: the URL of the home server's send command.
- `HOME_API_TOKEN`: the value sent in the `X-Api-Token` header when calling that command.
- `ZE_LOCAL_PARTS`: a comma-separated list of the parts before the @ sign in allowed ze.gs sender addresses. If it is not set, the app accepts any well-formed ze.gs address. The home server still sends only from addresses registered there.

## Read and reply to a message

Both actions need a session.

- `message_detail` reads a message by ID. It returns the subject, sender, recipients, date, and up to 100,000 characters of plain text. It does not mark the message as read or make other changes. /gmail/ uses it when you open a link from Reader.
- `prepare_reply` and `confirm_reply` send a reply to the original message. The server gets the recipient and subject from that message and ties its ID to the confirmation signature. Replies follow the same rules as new mail: `COMPOSE_MODE=send`, an audit sheet, prepare and confirm steps, no duplicate sends, and no message body in the audit log. The audit source is `reply`.

## Search and read threads

Both actions need a session and are read-only. They do not mark mail as read or archive it. The server skips threads it cannot read. If the search itself fails, it returns `search_failed`.

- `search_threads` takes `{query, page}` and searches by thread. By default it searches all mail, not just the inbox, and passes your query to Gmail as typed. If the query is empty, it uses `in:anywhere -in:spam -in:trash`, like Gmail's All Mail. Each page has 10 threads. The response contains the subject, sender, date, a 100-character preview of the newest message, message count, unread status, and whether the thread has attachments. It does not include full message bodies.
- `thread_detail` returns every message in the thread, with the subject, sender, recipients, date, and up to 100,000 characters of plain text. It also gives attachment names, types, and sizes. It does not return the attachment files.

## Search result cache

The four quick views (All Mail, Inbox, Unread, and Has Attachments) use a 10-minute CacheService cache for `search_threads`.

- The first search gets current results and saves them. If you open the view again within 10 minutes, it returns the saved results. There is no background refresh.
- The app runs a live search for other queries, after the cache expires, or when the request sets `fresh: true`. Fresh results update the cache.
- The app uses the Gmail API batch endpoint to get thread summaries in one request. It falls back to fetchAll if that call fails. fetchAll uses a UrlFetch call for each request in the batch.
- All apps on the account share the 20,000-call daily UrlFetch limit. The first cache refreshed every five minutes, up to 40 pages. On December 5, 2026, it used up the limit and caused other apps to fail, so the cache now fills only when requested.

## UrlFetch consumption counts

UrlFetch calls are counted per Pacific-Time day in script properties, because all apps on the account share the 20,000-call daily limit.

- POST `{"action":"urlfetch_stats","token":"…"}` returns `{"ok":true,"counts":{"2026-12-21":12}}` with the daily counts for the most recent 14 days.
- Set a dedicated `URLFETCH_STATS_TOKEN` script property in each environment. While it is unset or empty, or the token is wrong, the token entry returns only `{"ok":false}`. The token opens only `urlfetch_stats` and nothing else; do not reuse the ai-gas bridge token or the RSS token here.
- A signed-in owner's session (not one exchanged from a share link) can also read the counts with `{"action":"urlfetch_stats","sessionToken":"…"}`.

## Share links

Share links work like the temporary links in other apps. A signed-in user can create a link that lasts one month for a device that cannot use Google Sign-In. The URL carries the token in its `#share=` fragment. The client sends it to the backend in the `share_token` field.

- `issue_share_link` requires a session. It creates a token and returns it in plain text only once. The script properties keep the SHA-256 hash, the creator's identity and email, and the expiry time: `SHARE_TOKEN_HASH` / `SHARE_EXPIRES_AT` / `SHARE_EMAIL` / `SHARE_SUB`. The link lasts 30 days, like a session. Creating a new link turns off the old one.
- `validate_share` works before sign-in. If the `share_token` hash matches and the link has not expired, the server creates a normal session using the creator's identity. The server checks the allowed list again when it validates that session.

## Login code lookup (internal)

A caller on the home server that signs in to some service with an emailed temporary code can ask for the newest code after it triggers a login, so it can sign in again when its session expires. The caller supplies the exact recipient, sender, and subject to match, plus the fixed phrase the code follows in the mail body, so this endpoint knows nothing about any particular service. It is not a general mail search: every message is checked again against the supplied criteria, and only the code right after the supplied phrase is read.

- POST `{"action":"login_code","token":"…","since":"2026-12-06T21:00:00+09:00","recipient":"service@example.com","sender":"noreply@service.example","subject":"Here is your temporary login code","codePhrase":"Or copy/paste this temporary login code:"}`. The `since` value is when the caller triggered the login; it must carry a timezone, must not be in the future, and must be within the last 15 minutes. The recipient and sender must be plain addresses, and the subject and code phrase single-line text without quotes.
- Set a dedicated `LOGIN_CODE_TOKEN` script property (32–512 characters) in each environment. Without it, or with a wrong token, the endpoint returns only `{"ok":false}`. Do not reuse the ai-gas bridge token here.
- On success it returns only `{"ok":true,"code":"…","received_at":"…"}` for the newest matching mail at or after `since`. If there is none, it returns `{"ok":false,"error":"not_found"}`. It never returns the subject, sender, or body, and it does not mark mail as read or archive it.

## iMessage/SMS ingest (internal)

An iPhone Shortcuts automation can forward received iMessage/SMS messages into Gmail, so they can be read together with mail. The automation decides which messages match; this endpoint only mails what it is given, to the account owner, with a fixed subject shape. The caller cannot choose the recipient or the subject.

- POST `{"action":"imessage_ingest","token":"…","sender":"Service name","body":"message text","receivedAt":"2026-12-08T06:00:00+09:00"}`. `sender` (up to 200 characters) and `body` (up to 4,000 characters) are required. `receivedAt` is optional ISO 8601 with a timezone.
- Set a dedicated `IMESSAGE_TOKEN` script property (32–512 characters) in each environment. Without it, or with a wrong token, the endpoint returns only `{"ok":false}`. Do not reuse the ai-gas bridge token here: the token sits in plain text inside the shortcut, so keep it separate and change the property to revoke it on its own.
- The recipient is fixed on the server side and cannot be chosen by the caller. It is resolved from script properties, because the anonymous web app cannot read the owner's address from the session: `IMESSAGE_RECIPIENT` when set, otherwise the sole `ALLOWED_EMAILS` entry. Set `IMESSAGE_RECIPIENT` when `ALLOWED_EMAILS` lists several addresses. If no recipient can be determined, the endpoint returns `{"ok":false,"error":"recipient_unavailable"}` and sends nothing.
- On success it mails the owner with subject `[iMessage] <sender>: <first 40 characters of the body>`, then labels the thread `iMessage` (creating the label when needed), marks it read, and archives it out of the inbox, and returns `{"ok":true,"organized":true}`. Organizing is best-effort: if it fails, the ingest still succeeds and the response carries `"organized":false` instead. The same sender and body arriving again within 10 minutes returns `{"ok":true,"duplicate":true}` and is not mailed again, so several automations may match the same message.
- Shortcut side: make one shortcut that POSTs the JSON above to this script's `/exec` URL with "Get Contents of URL", taking `sender` and `body` from the automation input's Sender and Message. Then add a "Message" automation per keyword ("Message contains" a service name, for example), set it to run immediately, and point it at that shortcut. Only received messages that match an automation are forwarded; sent messages and attachments are not.
