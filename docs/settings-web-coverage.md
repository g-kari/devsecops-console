# Web 設定カバレッジの棚卸し（K450）

確認基準: `5176af5a4d459c5c8eadac67d92b7b325bc9cdb0`（2026-12-24）。
この資料は Web 設定拡張の出発点であり、現行製品の設定変更や接続成功を示すものではない。

## 現状

- `internal/config/config.go` の `Config` から、同ファイル内の入れ子構造体を展開し、YAMLキー61行を列挙した。別パッケージの構造体3行は集合として数え、内部の個別キーは次工程で展開する。資格情報リビジョンはYAML非対象。
- 27行は設定フォーム名と `handleSettingsSave` の対応を確認。10行は対象・RSS用の既存設定導線を確認した。いずれもソース上の導線確認であり、変更が稼働中のプロセスに反映されるか、全入力が保存されるか、再起動後も維持されるかは未検証。
- 14行は既存一般設定フォーム内で対応する編集導線を確認できなかった。3行は起動・保存先に関わるため、通常設定と同じ扱いにしない。
- 資格情報は別の3行、別構造体は3行、内部管理は1行。全体の網羅率を算出したものではない。CLI、環境変数、独立ストア、別パッケージの内部キーについても以下の追加棚卸しが必要。

|分類|行数|
|---|---:|
|内部管理|1|
|Webフォーム確認|27|
|専用Web導線確認|10|
|認証専用要整理|3|
|構造体の追加棚卸し|3|
|起動時設定|3|
|Web編集未確認|14|

## YAML設定の対応表

|設定キー|現状|確認した導線・次の確認|
|---|---|---|
|`config_revision`|内部管理|編集不可。楽観ロック用|
|`poll_interval`|Webフォーム確認|`poll_interval` → `/settings`|
|`targets[].owner`|専用Web導線確認|`/settings/targets/add`|
|`targets[].repo`|専用Web導線確認|`/settings/targets/add`|
|`targets[].excludes`|専用Web導線確認|`/settings/targets/{i}/excludes/add`|
|`slack.command_user_ids`|Webフォーム確認|`slack_command_user_ids` → `/settings`|
|`slack.channel_id`|Webフォーム確認|`slack_channel_id` → `/settings`|
|`slack.bot_token`|認証専用要整理|設定フォーム＋環境変数＋独立資格情報ストア|
|`slack.app_token`|認証専用要整理|設定フォーム＋環境変数＋独立資格情報ストア|
|`slack.allowed_user_ids`|Webフォーム確認|`slack_allowed_user_ids` → `/settings`|
|`discord.webhook_url`|認証専用要整理|設定フォーム＋環境変数＋独立資格情報ストア|
|`claude_path`|Webフォーム確認|`claude_path` → `/settings`|
|`codex_path`|Webフォーム確認|`codex_path` → `/settings`|
|`gh_path`|Webフォーム確認|`gh_path` → `/settings`|
|`github_auth`|構造体の追加棚卸し|別設定・TUI・認証文書を参照。個別キーの網羅未確認|
|`log_level`|Webフォーム確認|`log_level` → `/settings`|
|`data_path`|起動時設定|`--setup` / TUI が資料上対応。本体の再起動・移行境界を保つ|
|`web.host`|起動時設定|`--setup` / TUI が資料上対応。本体の再起動・移行境界を保つ|
|`web.port`|起動時設定|`--setup` / TUI が資料上対応。本体の再起動・移行境界を保つ|
|`evaluator.provider`|Webフォーム確認|`eval_provider` → `/settings`|
|`evaluator.claude_model`|Webフォーム確認|`eval_claude_model` → `/settings`|
|`evaluator.codex_model`|Webフォーム確認|`eval_codex_model` → `/settings`|
|`evaluator.hermes_model`|Webフォーム確認|`eval_hermes_model` → `/settings`|
|`evaluator.hermes_base_url`|Webフォーム確認|`eval_hermes_base_url` → `/settings`|
|`evaluator.auto_eval`|Webフォーム確認|`auto_eval` → `/settings`|
|`evaluator.min_severity`|Webフォーム確認|`eval_min_severity` → `/settings`|
|`evaluator.sandbox.runtime`|Webフォーム確認|`sandbox_runtime` → `/settings`|
|`evaluator.sandbox.container_path`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`evaluator.sandbox.container_cpus`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`evaluator.sandbox.apple_claude_image`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`evaluator.sandbox.apple_codex_image`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`evaluator.sandbox.enabled`|Webフォーム確認|`sandbox_enabled` → `/settings`|
|`evaluator.sandbox.image`|Webフォーム確認|`sandbox_image` → `/settings`|
|`evaluator.sandbox.codex_image`|Webフォーム確認|`sandbox_codex_image` → `/settings`|
|`evaluator.sandbox.claude_home`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`evaluator.sandbox.memory_limit`|Webフォーム確認|`sandbox_memory` → `/settings`|
|`evaluator.sandbox.cpu_limit`|Webフォーム確認|`sandbox_cpu` → `/settings`|
|`evaluator.sandbox.timeout`|Webフォーム確認|`sandbox_timeout` → `/settings`|
|`evaluator.max_eval_per_poll`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`notify_min_severity`|Webフォーム確認|`notify_min_severity` → `/settings`|
|`fetch_min_severity`|Webフォーム確認|`fetch_min_severity` → `/settings`|
|`active_months`|Webフォーム確認|`active_months` → `/settings`|
|`disable_approval`|Webフォーム確認|`disable_approval` → `/settings`|
|`rss.enabled`|専用Web導線確認|`/settings/rss/config`|
|`rss.refresh_interval`|専用Web導線確認|`/settings/rss/config`|
|`rss.request_timeout`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`rss.max_items_per_feed`|専用Web導線確認|`/settings/rss/config`|
|`rss.retention_days`|専用Web導線確認|`/settings/rss/config`|
|`rss.feeds[].name`|専用Web導線確認|`/settings/rss/{i}/edit`|
|`rss.feeds[].url`|専用Web導線確認|`/settings/rss/{i}/edit`|
|`rss.feeds[].enabled`|専用Web導線確認|`/settings/rss/{i}/toggle`|
|`service_profiles`|構造体の追加棚卸し|別設定・TUI・認証文書を参照。個別キーの網羅未確認|
|`assessments`|構造体の追加棚卸し|別設定・TUI・認証文書を参照。個別キーの網羅未確認|
|`threat.enabled`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`threat.kev_url`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`threat.epss_url`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`threat.interval`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`threat.timeout`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`business_calendar.timezone`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`business_calendar.holidays`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`notification_interval`|Webフォーム確認|`notification_interval` → `/settings`|

## CLI・環境変数・別ストア

`main.go` のフラグには設定値以外の実行モードも含まれる。画面からの変更を可能にする際、起動モード・配布操作・設定ファイルのパスを一般の編集フォームで即時変更しない。

|対象|現行の入口|方針|
|---|---|---|
|config、setup、setup-github-app、tui、tui-url、once、version、web-url|起動フラグ|現在の設定元／起動方式を案内。既存の認証・稼働状態を維持する。|
|log-level|起動フラグとYAML|実際の優先順位を記録し、保存値と実効値を区別。|
|check-update、update、update-repo、update-gh-path、auto-update、update-interval|起動フラグ、既存 `/settings/updates`|現行の更新状況表示を再利用。配布・更新は別操作。|
|resolution-evidence|合成照合のCLI|一般設定として公開しない。|
|SLACK_BOT_TOKEN、SLACK_APP_TOKEN、DISCORD_WEBHOOK_URL|環境変数、YAML、資格情報別ファイル|設定元と有無のみ表示。再表示せず、変更・解除は明示的に扱う。|
|SECURITY_NOTICE_AUTO_UPDATE|環境変数と起動フラグ|実効値と再起動要否を区別。|
|GitHub認証|既存CLI/明示設定、GitHub Appの導線|外部認証の設定を勝手に追加しない。既存の安全な管理方式・適用範囲を維持。|
|AI接続先| `/settings/ai` の既存接続先、端末のOpenAI互換設定|要約接続先と評価エンジン設定を区別。同じカードパターンを再利用しても用途を混同しない。|
|表示・Linear・Windows起動・フィードバック|既存設定ページの各案内|別設定ストア・OS管理・実際の書込み契約を追加確認。|

ソース上で確認した設定元は、YAMLの読込後に環境変数で上書きされ、その後独立した資格情報ストアが適用される箇所（`config.Load`）。すべての設定がこの順序とは限らない。現状の起動フラグや別ストア、TUIの保存・反映経路は次工程で確認する。

## 実装順序

1. 設定画面に既存の「設定済み」「接続確認済み」と設定元・反映待ちを分ける表示を用意。既存 K445 の導入チェックリストに接続し、別の導線を重複作成しない。
2. 既存評価用プロバイダーとAI接続先を用途別に表示し、カードの選択だけでは保存しない。必要な項目、既存の接続確認、保存、失敗時の説明を同じパターンにする。評価と要約の設定を勝手に共有しない。
3. 不足候補のうち、通常のアプリ設定で扱える項目から追加する。例: 評価件数上限、RSSのリクエストタイムアウト、営業日設定。それぞれ既存の検証・保存・並行更新・反映仕様を先に確認する。実行環境、資格情報、ネットワーク先は既存の安全な範囲を保ち、異なる制御を同一フォームから安易に変更しない。
4. 別構造体・別ストア・サービス起動設定を展開し、リロードできる値と再起動／外部管理が必要な値を分ける。
5. 将来の新規設定について、各キーが Web編集可能・読み取り表示・外部管理・起動時限定・内部管理のいずれかに分類されることをCIで検証。現資料の分類は静的確認のため、未確認の入力項目まで合格にはしない。

### 受入条件

- 同一設定を変更せず保存しても他の設定が変わらない。入力不正や保存失敗時は一部だけ反映されない。別画面で保存した新しい設定を古いフォームが上書きしない。
- 設定値・設定元・実効状態・必要な再起動を別々に表示する。秘密値を画面やログに再表示せず、公開範囲・既存権限を拡大しない。
- 初回導入、プロバイダー選択、未設定から設定画面への遷移、保存成功／失敗、再読込、既存値の保持をPC・スマホと合成データで確認。
- 合成DB・fixtureで検証し、本番の設定・資格情報・配備は変更しない。

## 確認したソース

- [設定定義と読込](../internal/config/config.go)、[設定例](../config.yaml.example)、[起動フラグ](../main.go)、[資格情報ストア](../internal/config/credentials.go)
- [Web設定](../internal/web/handlers.go)、[ルーティング](../internal/web/server.go)、[設定テンプレート](../internal/web/templates/settings.html)
- [AI接続先ハンドラー](../internal/web/ai_settings.go)、[AI接続先テンプレート](../internal/web/templates/ai_settings.html)、[更新状況](../internal/web/updates.go)
- [README](../README.md)、[GitHub認証](github-auth-context.md)、[AI要約](ai-summary.md)、[Linear](linear.md)

未実施: Go実行、保存や再起動の動的確認、設定画面の実ブラウザー受入、別パッケージ・独立ストア全体の網羅、製品UI実装。既存PR #287、#286の製品ファイルを変更しない。
