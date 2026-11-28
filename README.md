# gmail-gas

社用携帯（ブラウザのみ利用可・Google 系は会社アカウント必須）から個人 Gmail を使うための GAS です。

- メール投稿画面（フロントは freddiefujiwara.com/gmail/）
- 新着メールの RSS 出力（/reader で読む）
- ai-gas 向けの内部 API（Muse とのやり取りの Gmail 送受信を担当）

認証は Google サインインの ID トークンを GAS 側で検証し、許可リスト（スクリプトプロパティ `ALLOWED_EMAILS`）と照合します。許可外は fail closed です。

## 構成

- 本番・ステージングともスプレッドシートへのコンテナバインド
- `src/Code.js` を `build.js` で `dist/Code.gs` に変換し、clasp で push
- CI（Node CI）：main へのマージで本番、それ以外のブランチ push でステージングへデプロイ

## 状態

Google サインインとセッション認可の実装段階です。メール操作は未実装です。

## 認証の設定・検証

- 本番・ステージングのスクリプトプロパティに、それぞれのフロントが使う Google OAuth ウェブクライアントの ID を `GOOGLE_CLIENT_ID` として設定します。メールアドレスとシークレットはリポジトリに記載しません。
- `ALLOWED_EMAILS` はメールアドレスの完全一致リストです（カンマ、改行、空白区切り）。Gmail 以外は同じドメインの Google Workspace アカウントであることも確認します。
- `SESSION_SECRET` は環境ごとに独立した、ランダムな32バイト以上の値を使います（Base64等で保存可）。変更するとその環境のセッションがすべて無効になります。リストからアカウントを外した場合も、次の認可時に拒否します。
- Google の公開鍵で ID トークンの RS256 署名を検証し、発行元、対象クライアント、有効期限、確認済みアドレスを照合します。公開鍵の取得失敗や設定不足ではセッションを発行しません。

| API | JSON 本文 | 成功 |
| --- | --- | --- |
| POST | `{"action":"exchange_session","idToken":"…"}` | `{ok:true, sessionToken, expiresAt}` |
| POST | `{"action":"validate_session","sessionToken":"…"}` | `{ok:true, expiresAt}` |

スクリプトの入口は未認証・不正なリクエストや未実装の操作には `{"ok":false}` のみを返します。Apps Script Content Service はリダイレクトするため、クライアントはリダイレクトを追い、HTTP ステータスではなく JSON の `ok` を見ます。ブラウザから JSON 本文を送る場合は `Content-Type: text/plain;charset=UTF-8` とし、トークンは URL やログに載せないでください。

本番へマージする前に、ステージングの `/exec` が匿名で到達できること、許可リスト内の社用・私用アカウントだけが認証できること、許可外と無効なトークンが拒否されることを確認します。メールの読み書き・RSS・内部 API はこの段階では有効になりません。

## RSS プレビュー（架空メールのみ）

ステージングのスクリプトプロパティで `RSS_MODE=fixture` を設定すると、同じ2件の架空メールを返します。未設定時は拒否します。Gmail の読み取り・送信・既読化は行いません。

- GET `?o=rss&token=…`: `RSS_TOKEN` で認可。URLはサーバー側だけで扱い、Readerの共有フィード・取得プロキシ・ログには登録しません。
- POST `{"action":"read_rss_preview","sessionToken":"…"}`: 有効な Gmail セッションで認可し、`{ok:true,rss}` を返します。Reader から使う場合は、Reader 側でもオーナーセッションを確認してから専用経路で呼びます。
- 件名・差出人・日時・本文の抜粋を返します。メッセージごとの GUID は固定で、取得で項目が消えることはありません。メール本文は HTML として実行されない形で返します。
