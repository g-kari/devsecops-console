# Trivy CI 出力のオフライン再現

合成済みの JSON を既存の `import-trivy` で検証し、一時 SQLite に取り込む。Trivy の実行、GitHub からの取得、HTTP アップロード、認証、運用 DB、アプリの設定は不要。実際の CI 発行元の正当性や、現時点での鮮度は保証しない。

## 一括確認

リポジトリのルートで実行する。既存の Check と Trial の `go test ./...` でも同じテストが走る。

```sh
go test ./cmd/import-trivy -run '^TestTrivyCI' -count=1 -v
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

## 渡す情報と失敗時の扱い

- `--scope` は取込先が指定する。レポートのパス、`ArtifactName`、CI が申告した対象名から推測しない。
- `--input` は展開済みの報告（最大 10 MiB、標準入力なら `-`）。`--ci-manifest` は [v1 の出力記録](../internal/trivyartifact/README.md) で、報告の生バイト列の SHA-256 を持つ。ZIP のダイジェストや ImageID とは別に扱う。
- `--ci-expected` には独立した信頼元で確認済みの値を渡す。[照合用 JSON の例](../cmd/import-trivy/testdata/ci/filesystem.expected.json) はテスト用の固定値。マニフェストや報告からこの入力を生成してはならない。CLI は署名や権限を検証しない。両方の補助ファイルはローカルの通常ファイルで各 8 KiB 以内、例と同じキーを重複なく指定する。
- `trivy-ci-expected-v1` はリポジトリ、コミット、workflow、run、attempt、artifact、対象、スキャナー版、SHA-256、観測時刻を照合する。時刻は UTC の `Z` 表記。`run_started_at` から記録済みの `checked_at` までを正の `max_age`（例 `1h`）で制限する。`scan_status`、`export_status`、`retrieval_status` のすべてに `success` が必要。
- 取得の失敗・部分取得・未確認、期限超過、入力欠落、内容の不一致は DB を開く前に拒否する。空の報告への置換や通常モードへの切替は行わない。取得に成功しても観測範囲は常に `partial`。明示的な `Results: []` も以前の検出を自動で閉じる根拠にはならない。
- [取込準備](../internal/trivyingest/prepare.go) は scope とリポジトリ、workflow、run、attempt、artifact の ID から取込 UUID を決め、照合済みの観測時刻を使う。CI モードでは `--run-id`、`--observed-at` は指定できない。SHA-256 は受領記録に別途保持する。同じ UUID で報告のバイト列や観測時刻が変われば競合する。
- dry-run は DB を開かず、既存の受領記録との競合も判定しない。書込み後の出力失敗など結果が不明なら、[再送前の確認手順](security-phase1.md#retry-after-an-uncertain-import-result) に従う。再送時は同じ scope、報告、マニフェスト、照合用 JSON、DB を使う。
