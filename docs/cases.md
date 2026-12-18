# 調査案件のローカル管理

複数の検出を1件の調査案件にまとめ、担当・期限・判断理由・次の行動を引き継ぐための機能です。案件を終了しても、元の検出、証拠、対応状態、通知や承認フローは変わりません。

## 案件を作る

この版で初期化した既存のコンソールDBを使用します。`--db` を省略すると実行ディレクトリの `store.db` を開きます。以下の `ID1` と `ID2` は、検出詳細にある別々の Finding ID に置き換えてください。CVE、アラート番号、資産IDは使いません。

```sh
./dependabot-alert-notice case create --db store.db --findings ID1,ID2 --name "配備状況の確認" --owner team-a --due 2030-04-10T18:00:00+09:00 --reason "同じリリースで対応" --next "配備台帳を確認"
./dependabot-alert-notice case list --db store.db --finding ID1
```

- 対象は1〜30件。重複や存在しないIDがあれば、案件全体を登録しません。端末操作で後から対象を変えるには、新しい案件を作成してください。例外の記録は新しい案件に引き継ぎません。
- 一覧は案件ID順に最大20件ずつです。`--finding` を省くと全案件が対象になり、`--offset 20` で次のページを表示します。
- 作成結果のJSONにある `id` が案件ID、`revision` が現在の版番号です。日時はタイムゾーン付きの RFC 3339 で指定し、UTCで記録します。文字項目は各512バイト以内で、改行や制御文字は使えません。

## 引き継ぐ・履歴を見る

`CASE_ID` は案件IDに、`--revision` は手元で確認した最新の版番号に置き換えます。他の人が先に記録していれば、更新は失敗します。履歴を読み直し、変更内容を再確認してください。

```sh
./dependabot-alert-notice case update --db store.db --id CASE_ID --revision 1 --owner team-b --status in_progress --reason "担当チームが確認を開始"
./dependabot-alert-notice case show --db store.db --id CASE_ID
```

状態は新規 `new` で始まり、`triaged`、`in_progress`、`closed` を指定できます。終了後の通常更新はできません。`--next` で次の行動、`--due` で期限の前倒しを記録できます。再評価による期限の延長はできません。

`show` は各時点の記録を新しい順に20件ずつ返します。続きは `--before 15` など、表示された最小の版番号を指定してください。現在の期限超過と例外の状態は `list` の `overdue` と `exception_states` で確認できます。未終了の案件は期限に到達した時点から期限超過です。

## 期限付き例外の記録

案件内の検出1件に対する別途の承認を記録します。記録だけでリスクを受容したり、自動で承認したりする機能はありません。証拠はチケット番号などの参照を使います。補完策と見直し条件も必須です。

```sh
./dependabot-alert-notice case exception --db store.db --id CASE_ID --revision 2 --finding ID1 --until 2030-04-08T18:00:00+09:00 --approver reviewer-a --evidence DEC-12 --control "代替手順を適用" --review "次回配備で再確認" --reason "期限付きの承認を記録"
./dependabot-alert-notice case revoke --db store.db --id CASE_ID --revision 3 --finding ID1 --reason "承認の撤回を確認"
```

記録時刻から失効時刻の直前までが期間内 `in_period` です。失効 `expired` は参照時に判定され、撤回済みは `revoked` と表示されます。期間中の上書きはできません。終了した案件でも、期間中の記録は撤回できます。例外は期限の停止・延長、検出の非表示、通知の抑制には使いません。

## 表示範囲と制限

- 対応判断欄と単独の詳細画面に、関連する案件ID・進捗・期限と、この検出に対する例外の状態を表示します。Webからの書き込み機能はありません。
- 操作主体は実行したOSユーザー名です。承認者や証拠は入力者による記録で、本人確認や外部の承認照合は行いません。コマンド履歴、出力、DBに情報が残ります。秘密情報や証拠の本文を入力せず、ローカルの参照名を使ってください。
- この範囲では期限の自動計算、例外失効のプッシュ通知、他サービスとの案件同期は行いません。定期的に `case list` で確認してください。

## 合成認可での調査と引き継ぎの検証

以下は一時 DB と [合成 HTTP 認可](web-auth-contract.md#synthetic-http-integration) を使うテスト専用です。通常の Web サーバーや端末コマンドに新しい書き込み操作はありません。

| 検証経路 | 必要な権限 | 返す内容 |
| --- | --- | --- |
| `GET /api/v1/findings/{id}/cases` | 指定した Finding の資産で Viewer 以上 | 関連する案件の ID、状態、期限、期限超過と当該 Finding の例外期間の要約を最大20件 |
| `GET /api/v1/findings/{id}/cases/{caseID}` | 初回の全資産で Analyst または Admin | 現在の対象・解除済みの対象と案件の履歴。新しい順に20件で、続きは `?before=版番号` |
| 上記の各パスへの POST | 作成時の全資産で Analyst または Admin | 作成または変更が確定した案件の ID、版、状態 |

パスの Finding は案件の現在の対象に含まれる必要があります。資産は保存済みの Finding と照合し、`console` の権限からは推定しません。解除済みの対象も過去のコメントや例外記録に登場するため、履歴の閲覧と案件の変更には引き続きその資産の権限が必要です。

GET で受け取ったセッションごとの `csrf_token` をフォームに含めます。POST では Origin と単回使用のトークンを確認し、全操作に `reason`、作成以外には現在の `revision` が必要です。

**新しいトークンで同じ内容の `create` を再送すると、別の案件 ID で新規登録されます。** 作成内容による重複排除は行いません。応答が届かなかった場合は、再送前に対象の案件一覧と履歴を確認してください。

| `action` | 内容 |
| --- | --- |
| `create` | `/cases` に `finding_id` を対象ごとに1個、`name`、`owner`、`due`、任意の `next` を送ります。 |
| `update` | 案件の `owner`、`status`、`due`、`next` を端末操作と同じ規則で変更します。 |
| `comment` | `reason` をコメントとして追記します。 |
| `decision` | 案件についての判断理由と証拠参照 `evidence_ref` を記録します。承認や個別 Finding の判断には使いません。 |
| `detach` | `target` の Finding を対象から外します。最後の1件や期間中の例外がある対象は解除できません。 |
| `reopen` | 終了後に再発した対象を `target`、その観測 ID を `evidence_ref` で指定して案件を `in_progress` に戻します。期限は維持します。 |

対象解除は新しい版に反映します。初回の対応表と過去の版は残し、現在の一覧、要約、担当別・期限順から解除分を外します。履歴の `history` は各時点の案件記録です。`members` の出典、出典別 ID、`source_status`、`triage_status`、`attached` は参照時点の情報です。同じ CVE の別資産も個別に扱います。

終了後に許可する合成操作は再開だけです。明示的な再開には、最新の終了より後に同じ Finding の検出元で起きた `resolved` から `active` への直近の状態変更が必要です。観測の出典（`source`）と記録主体（`actor`）が一致するイベントのうち、直近の状態変更と指定した観測を照合し、現在も `active` であることを確認します。同じ状態の再取得や別の対象の観測では再開できません。再収集だけで案件は変わりません。

変更は案件の版と案件 ID に対する監査イベントを同じトランザクションで記録します。認可判断 ID、操作主体のハッシュ、時刻、変更前後の版で照合できます。コメント、証拠参照、各 Finding の観測本文は監査イベントに複製しません。権限の喪失や監査の失敗時は確定しません。実 IdP の失効処理と DB 確定の同期は検証範囲外です。

関連テストは `go test ./internal/store ./internal/web -run '^(TestInvestigation|TestWebAccessInvestigation)' -count=3` で実行できます。
