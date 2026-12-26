# Web 設定カバレッジの棚卸し（K450）

確認基準: `5176af5a4d459c5c8eadac67d92b7b325bc9cdb0`（2026-12-24）。
この資料は Web 設定拡張の出発点であり、現行製品の設定変更や接続成功を示すものではない。

## 12/24 の初回棚卸し（履歴）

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

## 12/26 の YAML 分類ゲート

確認基準: `0646fcbb4a3e601071807eb12bcd5c9d9bae5e61`（2026-12-26 JST）。初回棚卸しの3集合（GitHub認証・サービスプロファイル・CVE評価）を具体的な子キー43件に展開した。従来の58件の分類を維持し、現在の対応表は全101件（内部管理1、Webフォーム確認27、専用Web導線確認10、認証専用要整理7、起動時設定3、Web編集未確認53）。保留・未統合PRの実装を反映した件数ではない。

[分類テスト](../internal/config/settings_web_coverage_test.go) は `Config` の各型に対し、現在の対応表のキー・カテゴリ・根拠または次の確認を静的に照合する。新規キー、削除された古い行、重複、未知のYAML構造や分類を検出する。旧来の集合行に子を隠さない。構造体の配列は `[]`、文字列キーのマップ中の構造体配列は `{}[]` で論理パスを表す。time.Time は日時スカラー、プリミティブ値の配列と文字列マップはフィールド単位で分類する（配列の個々の値・動的マップキー・型変更そのものを検証するものではない）。

このゲートは設定値・資格情報を読み込まず、実際のWeb編集・保存・稼働反映・再起動・CLIフラグ・環境変数・独立ストアの網羅を保証しない。Web編集未確認や認証専用要整理は未検証のため残る工程。ソース上の旧来導線も実操作の合格扱いにしない。新しい設定では本表に具体的な導線または未確認時の次の確認を個別に記し、後続の実装・UI・保存テストで検証する。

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
|`github_auth.mode`|認証専用要整理|`ghcommand.Settings` と [GitHub認証](github-auth-context.md) の既存認証方式・対話設定を照合し、設定元と切替可否を確認。|
|`github_auth.host`|認証専用要整理|[GitHub認証](github-auth-context.md) の `github.com` 限定条件と表示・入力の一致を確認。|
|`github_auth.token_env`|認証専用要整理|[GitHub認証](github-auth-context.md) の環境変数名。秘密値は設定表・UIから取得せず、設定元と有無の表示を確認。|
|`github_auth.expected_login`|認証専用要整理|[GitHub認証](github-auth-context.md) のユーザートークン向け照合項目。Appモード等との排他と設定導線を確認。|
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
|`service_profiles[].id`|Web編集未確認|`model.ServiceProfile` の識別子。既存資産とプロファイルの選択・重複制御を確認。|
|`service_profiles[].extends`|Web編集未確認|`model.ServiceProfile` の継承元。設定UIで継承元と実効値の区別・循環の拒否を確認。|
|`service_profiles[].owner`|Web編集未確認|`model.ServiceProfile` の所有者。監視リポジトリとの関連付けと一致範囲を確認。|
|`service_profiles[].repo`|Web編集未確認|`model.ServiceProfile` のリポジトリ。対象資産への関連付け・編集導線を確認。|
|`service_profiles[].environment`|Web編集未確認|`model.ServiceProfile` の環境区分。資産・配備環境変更との整合を確認。|
|`service_profiles[].exposure`|Web編集未確認|`model.ServiceProfile` の露出区分。自動観測・手入力・不明を区別する導線を確認。|
|`service_profiles[].authentication`|Web編集未確認|`model.ServiceProfile` の認証境界。設定値と実際の観測を区別して表示する導線を確認。|
|`service_profiles[].business_criticality`|Web編集未確認|`model.ServiceProfile` の業務重要度。試算入力と保存済み設定変更を分けて確認。|
|`service_profiles[].max_outage_minutes`|Web編集未確認|`model.ServiceProfile` の許容停止時間（分）。単位・入力制約・変更の反映先を確認。|
|`service_profiles[].data_classification`|Web編集未確認|`model.ServiceProfile` のデータ分類。許可された分類値と資産設定導線を確認。|
|`service_profiles[].integrity_impact`|Web編集未確認|`model.ServiceProfile` の完全性への影響。影響値を保存する導線と試算の違いを確認。|
|`service_profiles[].privilege_scope`|Web編集未確認|`model.ServiceProfile` の権限影響範囲。候補値と編集・表示可否を確認。|
|`service_profiles[].owner_team`|Web編集未確認|`model.ServiceProfile` の担当チーム。既存担当情報との結び付けと表示範囲を確認。|
|`service_profiles[].reviewed_by`|Web編集未確認|`model.ServiceProfile` の確認者。認証済み操作と記録の対応・編集可否を確認。|
|`service_profiles[].reviewed_at`|Web編集未確認|`model.ServiceProfile` の確認日時。入力値・記録時刻と保存済み状態を区別する導線を確認。|
|`service_profiles[].review_due_at`|Web編集未確認|`model.ServiceProfile` の次回確認期限。日時入力・期限表示の整合を確認。|
|`assessments[].profile_id`|Web編集未確認|`model.CVEAssessment` の対象プロファイル識別子。関連付けと対象変更時の扱いを確認。|
|`assessments[].repo`|Web編集未確認|`model.CVEAssessment` のリポジトリ。監視資産と対象リポジトリの一致を確認。|
|`assessments[].advisory_key`|Web編集未確認|`model.CVEAssessment` の勧告識別子。検出・評価の対応付けと重複制御を確認。|
|`assessments[].applicability`|Web編集未確認|`model.CVEAssessment` の適用性。仮定・未確認・保存済み評価を区別した編集導線を確認。|
|`assessments[].reachability`|Web編集未確認|`model.CVEAssessment` の到達性。確認根拠と試算値を分離して扱う導線を確認。|
|`assessments[].mitigation`|Web編集未確認|`model.CVEAssessment` の軽減情報。手入力・根拠・反映状態を分離する導線を確認。|
|`assessments[].local_activity`|Web編集未確認|`model.CVEAssessment` の局所活動に関する評価入力。欠落と未確認を区別する導線を確認。|
|`assessments[].facts`|Web編集未確認|`model.CVEAssessment` の文字列マップ。キーと値の入力・来歴・未確認の扱いを確認（個々の動的キーは本表の対象外）。|
|`assessments[].deployment_revision`|Web編集未確認|`model.CVEAssessment` の配備リビジョン。対象の配備版との関連付け・古い評価の区別を確認。|
|`assessments[].evidence[].id`|Web編集未確認|`model.Evidence`（評価全体）の識別子。複数根拠の選択・重複制御を確認。|
|`assessments[].evidence[].source`|Web編集未確認|`model.Evidence`（評価全体）の情報源。来歴の入力・確認表示を確認。|
|`assessments[].evidence[].reference`|Web編集未確認|`model.Evidence`（評価全体）の参照。非公開情報に配慮した入力・表示範囲を確認。|
|`assessments[].evidence[].reviewer`|Web編集未確認|`model.Evidence`（評価全体）の確認者。認証済み操作との対応と記録の編集可否を確認。|
|`assessments[].evidence[].observed_at`|Web編集未確認|`model.Evidence`（評価全体）の観測日時。時刻の意味と保存・表示を確認。|
|`assessments[].evidence[].expires_at`|Web編集未確認|`model.Evidence`（評価全体）の失効日時。有効・失効・不明の表示と日時入力を確認。|
|`assessments[].evidence[].deployment_revision`|Web編集未確認|`model.Evidence`（評価全体）の配備リビジョン。評価対象の版との一致と履歴表示を確認。|
|`assessments[].evidence_by_fact{}[].id`|Web編集未確認|`model.Evidence`（事実別）の識別子。事実キーごとの関連付けと重複制御を確認。|
|`assessments[].evidence_by_fact{}[].source`|Web編集未確認|`model.Evidence`（事実別）の情報源。各事実に紐づいた来歴の編集・表示を確認。|
|`assessments[].evidence_by_fact{}[].reference`|Web編集未確認|`model.Evidence`（事実別）の参照。非公開情報に配慮し、各事実単位の入力・表示範囲を確認。|
|`assessments[].evidence_by_fact{}[].reviewer`|Web編集未確認|`model.Evidence`（事実別）の確認者。各事実の根拠と認証済み操作の関連を確認。|
|`assessments[].evidence_by_fact{}[].observed_at`|Web編集未確認|`model.Evidence`（事実別）の観測日時。事実単位の観測時刻の保存・表示を確認。|
|`assessments[].evidence_by_fact{}[].expires_at`|Web編集未確認|`model.Evidence`（事実別）の失効日時。各事実の根拠の有効性と期限を区別する導線を確認。|
|`assessments[].evidence_by_fact{}[].deployment_revision`|Web編集未確認|`model.Evidence`（事実別）の配備リビジョン。対象の版と事実ごとの根拠の対応を確認。|
|`threat.enabled`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`threat.kev_url`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`threat.epss_url`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`threat.interval`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`threat.timeout`|専用Web導線確認|`/settings#threat-timeout-settings` → `POST /settings/threat/timeout`（既存KEV/EPSSの待ち時間、次回取得から適用、保存で取得を開始しない）|
|`business_calendar.timezone`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`business_calendar.holidays`|Web編集未確認|既存の設定画面に対応フォーム未確認。TUIまたは別操作の実装を個別確認|
|`notification_interval`|Webフォーム確認|`notification_interval` → `/settings`|

## 脅威情報の取得タイムアウトの追加対応

脅威情報の取得タイムアウトのWeb設定候補は、基準 `76830c35ee4ab37144aef7170ee57c915f5044b3` から、上記の1行だけを専用Web導線確認に更新する（単独差分: 専用Web導線11、Web編集未確認52、全101件。他の未統合PRは含めない）。正のGo durationを明示的に保存する。従来の0以下の設定は既存コレクターでは実効10秒で、画面には保存値と実効値を分けて表示する。変更しない限り従来の値を維持し、この専用フォームを保存する場合だけ入力した正の値にする。取得先、有効/無効、取得間隔、実行契機を変更しない。HTTP保存・再読込・設定スナップショットの回帰は合成fixtureで検証し、実際の外部取得や設定画面全体の網羅を意味しない。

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

未実施: Go実行、保存や再起動の動的確認、設定画面の実ブラウザー受入、別パッケージの編集導線・独立ストア全体の網羅、製品UI実装。YAML型の分類のみを追加で照合する。既存PR #287、#286の製品ファイルを変更しない。
