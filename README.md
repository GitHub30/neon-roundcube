# NeonMail

**1つの PHP ファイル（`index.php`）だけでデプロイできる、Gmail 風のモダン Webメール PWA。**

外部ライブラリ・ビルド工程・`php-imap` 拡張を一切使わず、純 PHP による IMAP4rev1 / SMTP / MIME 実装とレスポンシブ PWA UI を `index.php` 単体に凝縮しています。

---

## 主な特徴

- **単一 PHP ファイル完結 & CORS 対応**
  - `index.php` を PHP 8.1〜8.5 環境に配置するだけで即稼働（`Access-Control-Allow-Origin: *` / `OPTIONS` プリフライト対応）。
  - Web App Manifest / Service Worker / PNG アイコン / OGP 画像 / Favicon / `robots.txt` / `sitemap.xml` / `llms.txt` / ARD AI Catalog まで単一ファイル内で配信。
- **PTR レコードによる IMAP/SMTP サーバー自動検出**
  - デフォルトではメールアドレスの `@` 以降のドメインから IP アドレスを取得し、逆引き PTR レコードを IMAP/SMTP サーバーとして自動解決（例: Xserver 等の共有サーバー証明書ホストへ厳密 TLS 検証のまま自動接続）。
  - 接続ダイアログの詳細設定から任意の IMAP/SMTP ホスト・ポート・暗号化方式（SSL/TLS / STARTTLS / なし）・表示名を手動指定することも可能。
- **マルチアカウント管理 & クエリパラメータ自動接続**
  - パスワード表示切替付きの接続ダイアログ。接続情報はブラウザ（`localStorage`）に保存され、ヘッダーのアカウントメニューから複数アカウントをワンクリックで切り替え可能。
  - `?user=admin@example.com&password=your_password` で自動接続し、接続試行直後に URL バーから認証情報を自動除去。接続失敗時はエラー理由付きで接続ダイアログを表示。
- **日本語メール文字化け完全対策**
  - `ISO-2022-JP-MS`（①㈱髙﨑等の機種依存文字・ESC シーケンス自動検知）、`Shift_JIS (CP932)`、`EUC-JP (EUCJP-win)`、`UTF-8`、誤宣言文字コードの再判定に対応。
  - マルチバイト途中で分割された RFC 2047 ヘッダー結合デコード、RFC 2231 継続添付ファイル名、`format=flowed; delsp=yes`、IMAP Modified UTF-7 フォルダ名に対応。
- **モダン UI / フルスクリーン PWA / アクセシビリティ**
  - PC（分割ペイン切替対応）・タブレット・モバイル対応レスポンシブ設計。
  - ライトモード / ダークモード（OS 設定自動連動＋手動切替）。
  - Gmail 互換キーボードショートカット＆タブ復帰時（`visibilitychange` / `focus`）の自動新着チェック。
  - OGP / SEO / AIO / AEO / GEO / LLMO（JSON-LD・`llms.txt`・ARD v0.91）対応、Lighthouse 全カテゴリ（Desktop / Mobile）100点設計。
- **セキュリティ対策**
  - サンドボックス `iframe`（スクリプト実行不可・オリジン隔離）＋内部 CSP による HTML メール隔離表示、外部トラッキング画像のデフォルトブロック。
  - プライベート IP / ループバック / リンクローカル / IPv4 射影 IPv6 / CGNAT / 非メールポートを遮断する SSRF・DNS リバインディング対策、IMAP/SMTP コマンド・ヘッダーインジェクション対策。

---

## 動作要件

- **PHP**: `8.1` 〜 `8.5`（PHP `8.5.14` 動作確認済み）
- **必須 PHP 拡張**: `openssl`, `mbstring`, `dom`, `json`（通常の PHP 環境に標準搭載）
- **推奨 PHP 拡張**: `gd`（PWA アイコン・OGP PNG 画像の動的生成に使用。未導入環境でもフォールバック動作）、`zlib`（gzip 圧縮）、`intl`（IDN 国際化ドメイン対応）
- ※ `php-imap` 拡張（PECL）は**不要**です。

---

## デプロイ方法

### 方法 1: レンタルサーバー（Xserver・さくら・ConoHa WING 等）へ 1 ファイル配置（推奨）

`index.php` の 1 ファイルだけをサーバーの公開ディレクトリにアップロードするだけで完了します。

1. 本リポジトリの `index.php` をダウンロードします。
2. FTP / SFTP またはサーバー管理パネルのファイルマネージャで、公開ディレクトリにアップロードします。
   - ルート直下に置く場合: `public_html/index.php` → `https://your-domain.example/`
   - サブディレクトリに置く場合: `public_html/mail/index.php` → `https://your-domain.example/mail/`
3. ブラウザでアップロード先 URL（**HTTPS 推奨**）へアクセスすれば、そのまま利用できます。

> **ヒント（任意設定）**: `.htaccess` なしでも `index.php` 単体でフル機能（PWA・CORS・API・OGP・JSON-LD・`<link rel="ai-catalog">`）が動作します。もしドメイン直下で `/robots.txt`・`/sitemap.xml`・`/llms.txt`・`/.well-known/ai-catalog.json` も `index.php` から直接配信したい場合のみ、以下の `.htaccess` を同ディレクトリに配置できます（Apache 環境向け・任意）。
>
> ```apache
> RewriteEngine On
> RewriteRule ^(robots\.txt|sitemap\.xml|llms\.txt|\.well-known/ai-catalog\.json|\.well-known/ard\.json)$ index.php [L]
> ```

### 方法 2: SSH / Git でサーバーへ直接デプロイ

```bash
# 例: 公開ディレクトリ配下の mail/ へ配置する場合
git clone https://github.com/GitHub30/neon-roundcube.git /path/to/public_html/mail
```

または `index.php` のみ取得する場合:

```bash
curl -fsSL https://raw.githubusercontent.com/GitHub30/neon-roundcube/main/index.php -o index.php
```

### 方法 3: ローカル環境での動作確認（PHP ビルトインサーバー）

```bash
PHP_CLI_SERVER_WORKERS=4 php -S 127.0.0.1:8080 index.php
```

起動後、ブラウザで `http://127.0.0.1:8080/` を開きます。  
※ `PHP_CLI_SERVER_WORKERS=4` を指定すると、フォルダ一覧とメール一覧の並列リクエストを快適に処理できます（Linux / macOS）。

### 方法 4: Docker で即時起動

```bash
docker run --rm -p 8080:80 \
  -v "$(pwd)/index.php:/var/www/html/index.php:ro" \
  php:8.4-apache
```

起動後、`http://localhost:8080/` にアクセスします（`gd` 拡張は任意ですが、必要な場合はカスタム Dockerfile で `docker-php-ext-install gd` を追加してください）。

---

## 使い方

### 1. 通常接続
1. アプリを開き、「アカウントを接続」ボタン（または右上のアカウントアイコン →「アカウントを追加」）をクリックします。
2. メールアドレス（`user`）とパスワード（`password`）を入力し、「接続して保存」をクリックします。
   - サーバー未入力時は、ドメインの IP から逆引き PTR レコードを自動解決して IMAP (`993/SSL`)・SMTP (`465/SSL`, 接続失敗時は `587/STARTTLS` 自動フォールバック) に接続します。
   - 任意のサーバーを使う場合は「詳細設定（IMAP / SMTP サーバー・オプション）」を展開して入力してください。

### 2. URL クエリパラメータによる自動接続

```text
https://your-domain.example/?user=admin@example.com&password=your_password
```

オプションで以下のパラメータも指定可能です:
- `imap_host`, `imap_port`, `imap_enc` (`ssl` / `starttls` / `none`)
- `smtp_host`, `smtp_port`, `smtp_enc` (`ssl` / `starttls` / `none`)
- `name`（送信時の表示名）、`verify_peer=0`（自己署名証明書を許可する場合）

自動接続の開始直後に URL から認証情報は自動で削除されます。認証や接続に失敗した場合は接続ダイアログがエラー付きで表示されます。

### 3. キーボードショートカット

| キー | 操作 |
| --- | --- |
| `c` | 新規メール作成 |
| `/` | 検索バーにフォーカス |
| `j` / `↓`、`k` / `↑` | 次 / 前のメールへ移動 |
| `o` / `Enter` | 選択中のメールを開く |
| `u` / `Esc` | 一覧に戻る / モーダルを閉じる |
| `r` / `a` / `f` | 返信 / 全員に返信 / 転送 |
| `s` | スター切替 |
| `x` | チェックボックス選択切替 |
| `Shift+I` / `Shift+U` | 既読 / 未読にする |
| `#` / `Delete` | 削除（ゴミ箱へ移動） |
| `Shift+R` | 最新メールを手動更新 |
| `g` → `i` / `s` / `t` / `d` | 受信トレイ / スター付き / 送信済み / 下書きへ移動 |
| `]` / `[` | 次 / 前のメールアカウントへ切替 |
| `1` 〜 `9` | 1〜9番目のメールアカウントへ直接切替 |
| `g` → `a` | アカウント切替メニューを開く |
| `Ctrl+Enter` / `Cmd+Enter` | 作成画面からメール送信 |
| `?` | ショートカット一覧を表示 |

---

## セキュリティ上の注意

- **必ず HTTPS 環境で運用してください**（Service Worker / PWA インストールおよび通信経路の暗号化のため）。
- 接続情報はブラウザの `localStorage` に保存されます。共有 PC 等で利用した場合は、利用後に右上のアカウントメニューから「削除」を実行してください。
- `?user=...&password=...` 形式の URL にはパスワードが含まれるため、他者への共有やブックマーク・アクセスログへの記録には十分注意してください。
- **内部ネットワーク / プライベート IP への接続（`NM_ALLOW_PRIVATE_NETWORK`）**:
  - デフォルトでは SSRF 対策として `127.0.0.1`・`10.0.0.0/8`・`172.16.0.0/12`・`192.168.0.0/16` 等のプライベート IP をブロックしています。
  - 同一サーバー上のメールや社内 LAN / ローカル開発環境のメールサーバーへ接続したい場合は、`index.php` 先頭の `NM_ALLOW_PRIVATE_NETWORK` を `true` に変更するか、サーバー環境変数 `NEONMAIL_ALLOW_PRIVATE_NETWORK=1` を設定してください（公開サーバーで有効にする場合は Basic 認証や IP 制限などのアクセス制御を必ず併用してください）。
  - `NM_ALLOW_PRIVATE_NETWORK` が `true` のときにメールドメインの IP が解決できない（IP 不明）場合は、`gethostname()` で取得した自サーバーのホスト名をデフォルトの接続先として使用します。
