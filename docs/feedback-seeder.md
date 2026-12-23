# ご意見・改善提案（Seeder連携候補）

## 利用者の導線

管理画面の設定にある「ご意見・改善提案」から使い勝手を1～5で評価し、使い勝手・不具合・機能要望・その他の分類と件名、困った点・期待した改善を入力する。確認画面に送信先、件名、分類、評価、詳細を表示する。利用者が確定した時だけ、設定済みのSeeder依頼受付へ送る。Seeder側で新規→レビュー済→タスク化→終了と扱う想定。送信直後は修正済みではない。

PNG/JPEG/WebPの画像を選択・クリップボードから貼り付けて確認できる（1枚、5 MiB以下）。画像はブラウザ内の一時キャンバスだけで表示し、サーバーに送るフィールド自体が存在しない。画面遷移・解除で消える。個人情報・認証情報・秘密情報を消してから選ぶこと。Seederへの画像添付は未実装・未確認であり、利用者に明示する。画像を本文のbase64に変換しない。

設定からの導線を先行し、全画面からのナビゲーションは進行中の共通デザイン変更の統合後に検討する。

## 現在の実装境界

- 設定済みのプロジェクトに束縛する `FeedbackSender`。既定は未設定で、プレビューは可能だが送信はできない。
- 一時プレビューはCSRFトークンに束縛され10分で失効、最大64件、送信操作で一度だけ消費する。期限切れの下書きは次の画面アクセスでメモリから除去する。外部送信結果が不明な場合は自動再送せず、確認IDと入力内容を照合画面に表示する。外部応答の生エラーを表示しない。登録参照が返った場合のみ成功と表示する。
- HTTP POST は既存CSRF・同一オリジン制御に従う。既存の認可つきリモート入口では、この新規外部操作に権限を追加せず拒否を維持する。
- `NewSeederFeedbackSender` は既存の認可済み `SeederRequestClient` を注入し、明示された projectId、title、description、priority=medium に変換する。ユーザー入力だけを渡し、ログ・端末情報・検出情報などは取得しない。

## 実接続の残り

参照できた公式のユーザー管理フォーク `g-kari/seeder-deploy`（commit 914f16c...）では `lib/mcp/server.ts` の create-request と `lib/services/requests.ts` の projectId/title/description/priority のスキーマ、および request.write 権限が確認されている。依頼受付をタスクに勝手に変更しない。現行DevSecOpsのGoコードには汎用MCPクライアントがないため、固定HTTPS接続先向けの限定Streamable HTTP実装を追加した。接続ポータルで create-request の露出は未確認。実環境で機能を確認できなければ送信ボタンを無効にする。

管理者が既存の利用可能なOAuthアクセストークンを安全なプロセス環境に提供し、ユーザーが選択した projectId・表示名とともに次の変数を明示設定する（既定では未設定）。

- DEVSECOPS_SEEDER_FEEDBACK_ENABLED=1
- DEVSECOPS_SEEDER_FEEDBACK_PROJECT_ID（選択したプロジェクトID）
- DEVSECOPS_SEEDER_FEEDBACK_PROJECT_NAME（表示名）
- DEVSECOPS_SEEDER_FEEDBACK_ACCESS_TOKEN（既存アクセストークン。値は設定ファイル、ログ、UI、シェル履歴に書かない）

コンソール自体の web.host は 127.0.0.1 または ::1 に明示設定する必要がある。既存全インターフェース公開設定では機能を有効にしない。未認証のプロキシ経由でこのローカル画面を公開しない。

固定の接続先は https://seeder-mcp.0g0.xyz/mcp のみ。プロセス起動時は変数を読むだけで外部通信しない。プレビュー時に initialize、notifications/initialized および tools/list で create-request の存在と入力スキーマを確認する。送信確定後は再度確認し、tools/call を一度だけ実行する。プロトコル互換性は 2025-11-25 / 2025-06-18 に限定。JSONおよび単一のSSE応答を受け取れるが、自動再接続・再送・リダイレクト・任意URL・認証取得や更新は行わない。失敗時には秘密情報や外部応答を出さない。実際に request.write が許されるかはサービス側で判定されるため、ツール存在だけでプロジェクト権限まで確認できたとは表示しない。現行フォークの native /api/mcp は個別のPAT経路であり、この固定OAuth経路に推測で置き換えない。

参照した公式プロトコル:
- https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
- https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle
- https://modelcontextprotocol.io/specification/2025-11-25/server/tools

確認IDを使った照合を優先し、非冪等 create-request を自動再送しない。管理者は、実環境に create-request が公開されていること、現在のトークンが対象プロジェクトの request.write を満たすことを別途確認する。

同フォークの app/api/uploads/image/route.ts には認証済みviewer sessionを要求する画像APIが存在する。画像取得はワークスペース内のサインイン済み利用者に許され、プロジェクト単位のACLではない。MCP OAuthとの互換性やプロジェクト単位の安全な添付・削除契約は未確認。これらを正式確認した後に、明示選択した画像のみを添付する別の承認付き操作として実装する。

現段階のテストは注入された偽クライアントだけを用い、実Seederへの依頼作成・添付・本番配備は行わない。
