# Trivy CI 出力のオフライン再現

合成済みの JSON を既存の `import-trivy` で検証し、一時 SQLite に取り込む。Trivy の実行、GitHub からの取得、HTTP アップロード、認証、運用 DB、アプリの設定は不要。実際の CI 発行元の正当性や、現時点での鮮度は保証しない。

## 一括確認

リポジトリのルートで実行する。既存の Check と Trial の `go test ./...` でも同じテストが走る。

```sh
go test ./cmd/import-trivy ./internal/store -run '^TestTrivyCI' -count=1 -v
```

テストは [合成 CI 出力](../cmd/import-trivy/testdata/ci) と [既存の image 報告](../internal/adapter/testdata/trivy-v2-synthetic.json) を読み、CLI の引数解析から取込後の台帳・資産・検出・観測まで確認する。一時 DB はテスト後に削除する。

## CLI で順に試す

次の例は Bash 用。新しい作業ディレクトリを作り、その中にだけ DB と実行ファイルを置く。入力は展開済みの JSON をそのまま渡す。改行変換や再整形でダイジェストが変わるため、ファイルの内容を加工しない。

```sh
set -eu
work=$(mktemp -d)
echo "$work"
go build -o "$work/import-trivy" ./cmd/import-trivy
ci=cmd/import-trivy/testdata/ci
replay() {
  name=$1
  report=$2
  shift 2
  "$work/import-trivy" --scope fixture:ci:primary --input "$report" \
    --ci-manifest "$ci/$name.manifest.json" --ci-expected "$ci/$name.expected.json" "$@"
}
replay filesystem "$ci/filesystem.json" --dry-run
replay filesystem "$ci/filesystem.json" --db "$work/fixture.db"
replay filesystem "$ci/filesystem.json" --db "$work/fixture.db"
replay image internal/adapter/testdata/trivy-v2-synthetic.json --db "$work/fixture.db"
replay empty "$ci/empty.json" --db "$work/fixture.db"
# 別の報告に差し替えると検証で失敗する。成功してはいけない。
if replay filesystem "$ci/empty.json" --db "$work/fixture.db"; then exit 1; fi
```

| 入力 | CI run / attempt / artifact | 取込結果 |
| --- | --- | --- |
| filesystem | 62 / 2 / 73 | dry-run と初回取込は同じ UUID、検出 1 件。再送だけが `replay: true` |
| image | 62 / 2 / 74 | 別の UUID、検出 1 件。資産はタグではなく不変の ImageID で識別 |
| empty | 63 / 2 / 75 | 検出 0 件の部分観測。先の 2 件は active のまま |
| filesystem に empty のバイト列を指定 | 62 / 2 / 73 | 終了コード 1。新しい取込記録なし |

正常時の台帳は 3 件、資産は filesystem の `synthetic/checkout` と container_image の `sha256:aaaa…` の 2 件になる。同じ `CVE-2099-0001` を別々に保持し、各観測から対応する取込 UUID をたどれる。`Status: fixed` は修正版があることを示す。これだけで解消扱いにはしない。

## 受領記録から対象を確認する

CI の取込 UUID は従来どおり、scope、リポジトリ名（小文字）、workflow、run、attempt、artifact の ID で決まる。これらに加え、照合済みの `target`、`commit`、`scanner_version` を台帳の `body_json.trivy_ci` に保存する。受領記録 `trivy-ci-v1` のハッシュにはこの来歴、報告の SHA-256、観測時刻、正規化後の内容が入る。補助 JSON 自体や再検証時刻は保存しない。

上の例で作った一時 DB だけを対象に、SQLite の読み取り専用接続で次の SQL を実行する。空の報告にも来歴が残る。同じ filesystem 報告を別の artifact として受け取ると、同じ検出に複数の観測が付き、各観測の取込 UUID から対象を区別できる。

```sql
SELECT r.id AS import_uuid, o.finding_id,
       json_extract(r.body_json, '$.trivy_ci.run_id') AS ci_run,
       json_extract(r.body_json, '$.trivy_ci.artifact_id') AS artifact,
       json_extract(r.body_json, '$.trivy_ci.target') AS target,
       json_extract(r.body_json, '$.trivy_ci.commit') AS commit_sha,
       json_extract(r.body_json, '$.trivy_ci.scanner_version') AS scanner
FROM ingest_runs AS r LEFT JOIN observations AS o ON o.ingest_run_id = r.id
WHERE r.connector = 'trivy' AND r.scope = 'fixture:ci:primary'
ORDER BY r.rowid, o.id;
```

同じ UUID のまま両方の補助 JSON で対象・コミット・スキャナー版のいずれかを変更すると、入力同士の照合は通っても DB への取込は `run ID conflict with stored receipt` で終了する。受領記録や観測は変わらず、元の入力での完全一致再送は `replay: true` になる。

旧 DB の行は書き換えない。従来のローカル取込と再送は `trivy-v1` のまま利用できる。来歴のない旧行では上記の CI 列が NULL になる。元の対象を確認できないため、同じ UUID での CI 再送は競合として扱う。補助 JSON の値で旧行を補完したり、識別子を付け替えて再送したりしない。

## 渡す情報と失敗時の扱い

- `--scope` は取込先が指定する。レポートのパス、`ArtifactName`、CI が申告した対象名から推測しない。
- `--input` は展開済みの報告（最大 10 MiB、標準入力なら `-`）。`--ci-manifest` は [v1 の出力記録](../internal/trivyartifact/README.md) で、報告の生バイト列の SHA-256 を持つ。ZIP のダイジェストや ImageID とは別に扱う。
- `--ci-expected` には独立した信頼元で確認済みの値を渡す。[照合用 JSON の例](../cmd/import-trivy/testdata/ci/filesystem.expected.json) はテスト用の固定値。マニフェストや報告からこの入力を生成してはならない。CLI は署名や権限を検証しない。両方の補助ファイルはローカルの通常ファイルで各 8 KiB 以内、例と同じキーを重複なく指定する。
- `trivy-ci-expected-v1` はリポジトリ、コミット、workflow、run、attempt、artifact、対象、スキャナー版、SHA-256、観測時刻を照合する。時刻は UTC の `Z` 表記。`run_started_at` から記録済みの `checked_at` までを正の `max_age`（例 `1h`）で制限する。`scan_status`、`export_status`、`retrieval_status` のすべてに `success` が必要。
- 取得の失敗・部分取得・未確認、期限超過、入力欠落、内容の不一致は DB を開く前に拒否する。空の報告への置換や通常モードへの切替は行わない。取得に成功しても観測範囲は常に `partial`。明示的な `Results: []` も以前の検出を自動で閉じる根拠にはならない。
- 未対応報告の案内は形式の識別のみ。既存の受理範囲（SchemaVersion 2 の filesystem / container_image）を拡張しない。Trivy の repository / cyclonedx / spdx 報告は未対応。SBOM 由来の Trivy 脆弱性報告と単独の CycloneDX 1.6 / SPDX 2.3 台帳文書は別物で、前者を `import-sbom` に渡さない。単独の CycloneDX であっても別の [SBOM 受領契約](cyclonedx-sbom.md) と独立した対象照合を満たす必要がある。未知・曖昧な形式は従来の一般エラーになる。案内は既存の報告拒否後だけ、CI では期待値・マニフェスト・報告 hash の照合後の報告形式エラーに限る。未対応報告は終了コード 1、標準出力に検出件数なし、DB を開かない。検出 0 や coverage として扱わない。
- [取込準備](../internal/trivyingest/prepare.go) は照合済みの観測時刻を使う。CI モードでは `--run-id`、`--observed-at` は指定できない。同じ UUID で報告のバイト列や観測時刻が変わっても競合する。
- dry-run は DB を開かず、既存の受領記録との競合も判定しない。書込み後の出力失敗など結果が不明なら、[再送前の確認手順](security-phase1.md#retry-after-an-uncertain-import-result) に従う。再送時は同じ scope、報告、マニフェスト、照合用 JSON、DB を使う。
