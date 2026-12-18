# Cloudflare WAF の15分集計を合成データで確認する

`preview-waf` は、指定された集計だけを使い、ルールごとに取得できた区間と要調査の区間を示す。アプリの設定・運用 DB を読み書きせず、Cloudflare への通信、通知、対応状態の変更を行わない。[初版の受入例](findings-ui-spec.md#受入例) を運用データから切り離して再現する。

## 欠落の例

リポジトリのルートで、[合成データ](../cmd/preview-waf/testdata/missing.json) を標準入力に渡す。次の例は Bash で JSON を表示し、同じ内容を単体で開ける HTML に出力する。

```sh
go run ./cmd/preview-waf < cmd/preview-waf/testdata/missing.json
go run ./cmd/preview-waf --html < cmd/preview-waf/testdata/missing.json > waf-report.html
```

PowerShell では次の手順で HTML を作成できる。

```powershell
go build -o "$env:TEMP\preview-waf.exe" ./cmd/preview-waf
Start-Process -FilePath "$env:TEMP\preview-waf.exe" -ArgumentList '--html' -RedirectStandardInput (Resolve-Path 'cmd/preview-waf/testdata/missing.json').Path -RedirectStandardOutput (Join-Path $env:TEMP 'waf-report.html') -WindowStyle Hidden -Wait
```

`account-1 / zone-1 / rule-1 / block` の対象日は 2026年12月16日。10時から11時までの60分中、取得済みは45分。前日の同時間帯は10件だが、**対象日の合計と前日比は保留**となる。

| 区間（UTC） | 表示 | 判断 |
| --- | --- | --- |
| 10:00–10:15 | 正常 0件 | 完全な取得で0件と確認できた。 |
| 10:15–10:30 | 欠落 | この区間の集計を再確認する。 |
| 10:30–10:45 | 12件・遅延・要調査 | 10件以上なのでこの区間だけに Finding がある。要調査を開くと検出 ID が分かる。 |
| 10:45–11:00 | 3件 | 閾値未満。 |

欠落した区間に `full` の1件を補って再実行すると、期間合計は16件、前日比は +60.0% になる。同じ区間を `partial` にすると再び保留になる。ブロック件数だけで侵害や深刻度は判定しない。

## 入力と判定の範囲

以下はプレビュー用の条件。実サービスの契約や保持期間、推奨閾値を表すものではない。

- `schema` は `cloudflare-waf-synthetic-v1`。UTF-8 の JSON 1件、最大 1 MiB。`targets` を1〜16件、`aggregates` を0〜4,096件指定する。空配列でも対象の全区間を照合する。
- 対象は `account`・`zone`・`rule`・`action` の組み合わせで一意にする。識別子には `account-`、`zone-`、`rule-` に1〜999999の整数を先頭ゼロなしで続けた合成名だけを使う。動作は `block`、`managed_challenge`、`log`。各対象に15分あたりの `threshold` を1〜10¹²件の整数で明示する。
- 日時は UTC の RFC 3339（末尾 `Z`、小数秒は最大9桁）。対象期間は `[start, end)`、両端は正時から15分刻み、長さは15分〜24時間とする。`as_of` は対象期間の終了以降を指定する。前日は同じ期間を24時間前に移した範囲。
- 各集計は対象と同じ4項目に加え、15分区間の `start`、集計の更新時刻 `updated_at`、`state` を持つ。更新時刻は区間終了から `as_of` まで。`full` と `partial` は `count`（0〜10¹²件の整数）が必須。`failed` に件数は付けない。対象外、期間外、未知の項目、重複した JSON キー、不正値がある入力は全体を拒否し、内容をエラーに転記しない。
- 同じ対象・区間に対する再送は加算しない。`updated_at` が最新の値を採用する。最新時刻が同じで状態や件数が異なる場合は `conflict` とし、それより新しい補正で再判定する。入力の並び順には依存しない。
- 未着は区間終了後15分未満を `waiting`、以後を `missing` とする。15分を過ぎた更新は `late` を付けて元の区間に反映する。更新時刻は合成データ上の値で、実配送の遅延は測定しない。
- `retention_hours` に1〜168時間の整数を指定する。区間終了から指定時間以上経過した区間は補正の有無によらず `expired` とし、件数・更新時刻・Finding を出力しない。保持期限は今回の計算の有効範囲。プレビューは入力や結果を永続化せず、利用者が出力したファイルを削除しない。

## 結果の読み方

`cloudflare-waf-synthetic-report-v1` の `rules` は指定した対象順で、`current` と `previous` に開始時刻順の `windows` がある。各期間の `complete` は完全な区間数。完全な区間だけに数値の `count` がある。部分取得・失敗・欠落・到着待ち・競合・期限切れは個別に表示し、件数は `null` とする。全区間が完全な期間だけ `total` を返す。両期間の合計があり、前日が正のときだけ `change_percent` を「（対象日合計 − 前日合計）÷ 前日合計 × 100」で算出する。保留は `null` で示す。

現在の期間で、完全な15分区間が閾値以上なら、その区間に共通モデルの `finding` を1件付ける。別の区間に欠落があっても、確定した区間の根拠は残す。検出 ID は Cloudflare・対象・動作・時間窓で固定する。件数・閾値・更新時刻の変化は観測の指紋に反映する。前日の比較用集計は Finding にしない。再実行は毎回スナップショット全体を渡し、結果の変化を運用上の解消判定には使わない。

生ログ、IP、URL、リクエスト本文、Cookie、トークン、実在の対象情報を入力しない。実接続に進む場合は、別途、取得方法、必要権限、費用、レート制限、個人情報、保持条件を確認する。
