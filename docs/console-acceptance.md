# 概要から対応判断までの画面例と確認手順

2026年12月17日、[PR #227 までの main](https://github.com/g-kari/devsecops-console/commit/e45951f8e9312f4a586eada910a828b89c6fceea) に今回の変更を加えた開発版で確認しました。画像のリポジトリ、検出、評価、モデルはすべて合成データです。実アカウントや端末の自動起動設定は使っていません。

## 一つの案件を確認する

1. [概要](media/console/overview.png)で件数を見て、[対応一覧](media/console/findings.png)でパッケージ、検出時の版、修正版、識別番号を照合します。版が不明なら、実際に配備している版を担当者が確認します。
2. 案件を選び、「AI の一次整理」を開きます。既存の Dependabot 評価から、想定される影響・利用条件・提案と、評価日時・モデルを読みます。担当者が[元の記録](media/console/original.png)と実際の利用状況を照合し、対応を決めます。
3. 環境が不明なら[配備情報の入力](media/console/environment.png)に進みます。「保存して戻る」で判断欄へ戻り、手入力した内容を確認します。[対応候補](media/console/actions.png)からも編集でき、取り消すと元の候補に戻ります。

![対応一覧と判断欄の右に、保存済みの AI 評価と担当者の確認事項を表示](media/console/review.png)

狭い画面では直近の列を表示します。[モバイルの一覧](media/console/mobile-dark.png)・[メニュー](media/console/navigation.png)・[一次整理](media/console/mobile-review.png)・[幅320pxの概要](media/console/overview-320.png)も確認しました。

## 項目別の確認結果

| 操作 | 確認結果 | 回帰テスト・画面 |
| --- | --- | --- |
| 概要を直接開く | Chromium で連続3回 HTTP 200。集計待ちの上限は8秒、ハンドラー全体の応答上限は9秒。設定取得が競合した場合は範囲不明の件数を出さず、再試行を案内。実環境で読み込みが終わらなかった原因は未確定 | `TestOverviewResponseDeadlineIndependentlyBoundsSlowRead`、`TestOverviewBusySettingsOffersRetryWithoutUnscopedReads` |
| ブラウザーが概要を先読みする | 設定更新と競合すると従来は 503。クエリのない `/security` の `Sec-Purpose` または `Purpose` が先読みを示す場合は、集計せずに本文のない 204。次の通常アクセスは最新の件数を取得 | `TestOverviewPrefetchSkipsContendedSettingsAndRealNavigationReadsFreshData` |
| パッケージと版を照合する | 概要、一覧、単独詳細、右に開く詳細で同じ名称・版・識別番号を表示。未設定の画面から監視設定に移動 | `TestOverviewAndDetailDisplayTheSamePackageVersionAndIdentifier` |
| 取得後のリポジトリを除外し、再登録する | 既存4,001件から4,000件を除外して1件、再登録で4,001件。ブラウザーでも2件→1件→2件。除外前に開いた編集画面からの保存を止め、履歴を保持 | [保存履歴](media/console/history.png)、`TestOverviewBulkExclusionAndRestoration`、`TestRepositoryExclusionImmediatelyChangesExistingFindings` |
| 保存済みの評価を開く | 他のリポジトリの同番号の評価や、入力変更前の提案を表示しない。閲覧による外部送信・自動承認・解消はなし | [評価の条件](ai-summary.md)、`TestFindingReviewIsReadOnlyAndBoundToCurrentObservation` |
| [Linear](linear.md) を設定から検索し、Enter で移動する | `linear check` で利用者とチームを確認。DB と案件は不要。既存課題の紐付け、明示承認による起票、同期は従来の CLI を使用 | [Linear 設定](media/console/linear.png)、`TestLinearCheckNeedsNoDBOrFindingAndNeverCreates`、`TestLinearApprovalIsScopedAndOnlyCreatesOnce` |
| [GitHub App](github-auth-context.md) を選択する | `--setup-github-app` は gh を要求せず、鍵も読み込まない。保存前に確認し、除外設定を保持。指定したリポジトリの読み取りに限定。従来の gh 設定も利用可能 | [設定画面](media/console/github-app.png)、`TestGitHubAppSetupDoesNotRequireCLIOrReadKey`、`TestAppSetupMigrationPreservesExclusionAndRequiresConfirmation` |
| AI 接続先のモデルを選択する | ローカルで選択した接続先のモデル一覧を模擬応答で確認。公開資料用の手動コマンドを表示。生成は未実行 | [モデル別の手順](media/console/provider.png)、`TestAISettingsChecksOnlyTheSelectedProfile` |
| [Windows 自動起動](windows-startup.md) の手順を開く | 既定は未登録。正式版と明示確認の条件を模擬テストで検証 | [設定画面](media/console/startup.png)、`TestStartupRequiresExplicitConfirmation`、`TestStartupCommandOnlyRunsInstalledRelease` |
| [製品紹介](https://devsecops-console.0g0.workers.dev/) の操作例を選ぶ | 3例の切り替えと配色変更をローカルで確認。公開 DNS の2つの宛先へホスト名を指定して HTTPS 200 と配信 HTML の一致を確認 | [PC](media/console/landing.png)・[モバイル](media/console/landing-mobile.png)・[幅320px](media/console/landing-320.png) |

## 検証範囲

- Windows で Go 1.27.5 と `scripts/check.ps1` を使い、書式・静的検査・全パッケージのテストとビルドを確認しました。レース検出はローカルの対象外です。
- `design-system` で `npm test` の44件、Storybook ビルド、`npm run test:stories` の26件が成功しました。ログの再接続、保存検索、ブラウザー検証スクリプトの自己テストも実行しました。
- 一時 SQLite と Go のテストサーバー上で Chromium を操作し、幅320、390、1440、1520px で撮影しました。画面全体と表示中の各列に横方向のはみ出しがなく、テスト中の外部リクエストは0件でした。
- 実際の GitHub App のインストールと読み取り権限、Linear の認証とチーム、AI 接続先の応答、正式配布版での Windows サインインと解除は各利用環境で別途確認が必要です。

## スマホで設定を探す

幅390pxのダーク表示で「項目一覧」を開き、同じ位置までスクロールしました。[修正前（0e18e08）](media/console/settings-exclusions-before.png)は目次が除外リストに重なりました。[修正後](media/console/settings-exclusions-after.png)はテスト用のリポジトリ9件すべてで「除外を解除」をタップできました。[幅320pxで「表示・配色」を選んだ画面](media/console/settings-appearance-320.png)では、目次が閉じて配色の選択欄と保存ボタンが見えます。

## 表示の自動保存と通知の確認

- JavaScript 有効時は配色・文字サイズ・表示密度・補足説明だけをブラウザーごとに自動保存します。保存後も開いている設定と入力内容は維持します。失敗時や JavaScript 無効時は「表示設定を保存」を使えます。
- 一般設定の変更は「設定を保存」でまとめて確定します。入力を取り消すと未保存表示も消えます。通知先・キーは表示の自動保存には含めません。
- 「通知の間隔・条件」では入力中の重要度と間隔の例を確認できます。テスト通知のプレビューは固定文です。送信する場合は本体の localhost で一般設定を保存し、Slack または Discord を選び、確認ダイアログで確定します。実際の検出データは含めません。結果不明時は宛先を確認し、自動再送は行いません。
- 自動試験は模擬送信のみです。保存済みの通知先、古い設定版、重複入力、未確認操作、外部サービスのエラーを `TestNotificationCheckOnlyUsesSavedDestinations` で検証します。
