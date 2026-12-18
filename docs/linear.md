# Linear と対応案件を関連付ける

対応一覧で案件を選び、「対応判断」から「Linear の課題」を開く。チームごとの Issue と最後に確認した状態が表示される。Linear の完了と検出元の解消は別々に扱う。

## 準備

- 自分が使用を許可された Linear ワークスペースの個人用 API キーを、コマンドを実行するプロセスの環境変数 `LINEAR_API_KEY` に設定する。閲覧には Read、新規起票には加えて Create and update issues の権限を付与し、対象チームに限定する。キーを YAML、コマンドの引数、Issue 本文に書かない。普段の常駐プロセスに渡す必要はない。
- Linear のチームを開き、コマンドメニューの Copy model UUID でチーム UUID を取得する。環境変数 `LINEAR_TEAM_ID` または各コマンドの `--team` に設定する。引数が優先される。
- 以下の例は同じ端末で、対象を取り込んだ既存の SQLite ファイルを使う。既定は作業ディレクトリの `store.db`。更新した本体を一度起動し、連携用のテーブルを準備しておく。コマンドは新規 DB を作成せず、スキーマを変更しない。本体で別の `data_path` を設定した場合は各コマンドに `--db <実際のパス>` を付ける。実行ファイル名と Finding UUID は手元の値に置き換える。Web の「Linear の課題」には対象 ID 入りのコマンドを表示する。

## チームへの接続を確認する

「設定」で Linear を検索すると手順を確認できます。環境変数を設定した端末で、対象のチーム略号と UUID を確認してください。

```sh
./dependabot-alert-notice linear check
```

`--team <チーム UUID>` で対象を指定できます。利用者とチームの読み取りだけを行います。DB と Finding は不要です。起票権限の確認や Issue の作成は行いません。

## 既存の Issue を使う

```sh
./dependabot-alert-notice linear link --finding <Finding UUID> --issue DEV-42
```

Issue 番号または UUID を指定する。対象チームと一致した場合に、関連をローカルに記録する。Linear の既存 Issue は変更しない。同じ案件を複数チームで扱う場合は `--team` を切り替える。1件の Finding と1チームの組み合わせに対して、登録できる Issue は1件。別の Issue で上書きしない。

## 新規 Issue を1件作成する

```sh
./dependabot-alert-notice linear preview --finding <Finding UUID>
./dependabot-alert-notice linear create --finding <Finding UUID> --approve <確認コード>
```

1. `preview` は Linear から利用者とチームを読み取る。この時点で案件の内容は送信しない。
2. チーム名の略号と UUID、実行者 ID、件名、本文を確認する。標準の送信内容は定型文、Finding UUID、形式を確認した CVE 番号がある場合はその番号。検出元の原文、資産名、ファイルパス、証拠、AI 要約は含めない。任意の件名を指定する場合は両方のコマンドで同じ `--title` を使う。入力した件名は送信され、端末の履歴に残る可能性もある。
3. 送信先と内容を許可する場合だけ `create` を実行する。実際に Linear の Issue が作成され、チーム側の通知や自動処理が動く場合がある。実行者、宛先、案件、内容が変わったら再度確認する。検出中で、解消済み・リスク受容済みに該当しない案件が対象。

確認コードは対象と内容の一致を検査する。端末と DB の操作権限を持つ本人の確認を前提とし、別の承認者を認証する機能はない。Web の画面表示や既存アラートの承認で起票することはない。

## 状態を更新・照合する

```sh
./dependabot-alert-notice linear sync --finding <Finding UUID>
```

- 保存した Issue UUID を使って読み取り、同じチーム・同じ Issue の状態だけを更新する。Web ページを再読込して確認する。Webhook、定期実行、Linear への状態の書き戻しは行わない。
- 作成前にローカル DB に UUID を予約する。タイムアウト、API エラー、応答保存前の中断などで結果が未確認の場合も予約を残す。再送せず `sync` で照合する。見つからない場合はワークスペース、チーム、権限、Linear 側の作成状況を確認する。未作成を断定できないため、照合に失敗しても予約は自動で解除しない。
- **未作成を確認したときだけ再試行する。** たとえば作成権限が不足し、管理者が拒否と未作成を確認した場合は、原因を解消する。次に `preview` と `create` の両方に同じ `--retry-id <予約済みの Issue UUID>` を付け、新しく確認したコードを使う。同じ UUID を再利用し、確認済みの関連や古い確認コードは受け付けない。通信エラーや権限不足で見つからないだけの場合は再試行しない。
- 予約と状態更新はローカルの履歴に記録する。重複防止の範囲は同じ DB 内。別の DB や復元前のコピーから同時に作成しない。認証情報は DB に記録しない。DB の閲覧者には関連付けた Issue 番号・状態と操作履歴が見えるため、閲覧範囲を確認する。

## 参照先

[Linear GraphQL API](https://linear.app/developers/graphql) ／ [API キーの権限](https://linear.app/docs/api-and-webhooks) ／ [公式スキーマの IssueCreateInput](https://github.com/linear/linear/blob/master/packages/sdk/src/schema.graphql)

送信先は `https://api.linear.app/graphql` に固定。チーム、利用者、Issue の読み取りと `issueCreate` だけを使う。テストには架空のデータと差し替え可能な通信処理を使用する。
