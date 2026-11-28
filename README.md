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

デプロイ基盤のみ構築済み。アプリケーションの実装は未着手です。
