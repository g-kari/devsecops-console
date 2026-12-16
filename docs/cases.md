# 調査案件のローカル管理

複数の検出を1件の調査案件にまとめ、担当・期限・判断理由・次の行動を引き継ぐための機能です。案件を終了しても、元の検出、証拠、対応状態、通知や承認フローは変わりません。

## 案件を作る

この版で初期化した既存のコンソールDBを使用します。`--db` を省略すると実行ディレクトリの `store.db` を開きます。以下の `ID1` と `ID2` は、検出詳細にある別々の Finding ID に置き換えてください。CVE、アラート番号、資産IDは使いません。

```sh
./dependabot-alert-notice case create --db store.db --findings ID1,ID2 --name "配備状況の確認" --owner team-a --due 2030-04-10T18:00:00+09:00 --reason "同じリリースで対応" --next "配備台帳を確認"
./dependabot-alert-notice case list --db store.db --finding ID1
```

- 対象は1〜30件。重複や存在しないIDがあれば、案件全体を登録しません。後から対象が変わる場合は、新しい案件を作成してください。例外の記録は新しい案件に引き継ぎません。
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
