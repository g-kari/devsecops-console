# 配布物ごとに CycloneDX を照合する

KAZAMI-284 のオフライン経路。配布記録から独立に指定した資産名、ビルド番号、配布物 ID の **3 項目すべて** が一致するときだけ構成表を採用する。入力は手動で渡す。外部サービス、スキャナー、定期ジョブ、SPDX、実環境の配備確認は対象外。

## 合成データで試す

リポジトリ直下から Bash で実行する。`--db` には作成・移行してよいローカル SQLite ファイルを指定する。既存ファイルは先にバックアップする。`--dry-run` は単一入力の検証のみで DB を開かない。空の `--db=` も指定扱いなので dry run と併用できない。履歴の `--offset 0` は有効だが、履歴以外では 0 を明示してもエラーになる。読み取りモードに取り込み用フラグを空値で渡すこともできない。DB パスの未指定・空値は標準入力を待つ前にエラーとなる。次の例は一時ディレクトリに新規作成する。

```bash
dir=$(mktemp -d)
target=(--asset payments --build 007 --artifact sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)
doc=(--kind sbom --status complete --observed-at 2026-12-01T01:00:00Z)
go run ./cmd/import-sbom "${target[@]}" "${doc[@]}" --dry-run < internal/adapter/testdata/sbom.json
sbom() { go run ./cmd/import-sbom "${target[@]}" --db "$dir/fixture.sqlite" "$@"; }
sbom "${doc[@]}" < internal/adapter/testdata/sbom.json
sbom --kind feed --status complete --observed-at 2026-12-01T02:00:00Z <<'JSON'
{"source":"fixture-db","timestamp":"2026-12-01T00:00:00Z","version":1,"entries":[{"purl":"pkg:npm/example@1.0.0","cve":"CVE-2026-1234"}]}
JSON
sbom --current
sbom --kind sbom --status missing --observed-at 2026-12-01T03:00:00Z < /dev/null
sbom --current
sbom --history
```

同じ CVE で文書内の指摘と合成フィードの候補が各 1 件になる。欠落を記録すると `components` と両候補数が `null` になり、前の候補は解消されない。`--build 008` では `007` の内容を一切参照しない。`--current` と `--history` は既存 DB の読み取り専用。履歴は到着順の新しい側から最大 10 件で、`--offset 10` で次のページを読める。

## 入力契約

[合成例](../internal/adapter/testdata/sbom.json) は [CycloneDX JSON 1.6](https://cyclonedx.org/docs/1.6/json/) の限定形式。文書の版 `version` と部品の版を区別する。1 入力は UTF-8 で 2 MiB まで。部品と照合候補はそれぞれ最大 4,096 件。重複キー、未対応の項目、入れ子、条件付きの影響範囲や VEX は拒否する。生成元の認証や配布物本体のハッシュ計算は行わない。

| 配布記録 | 文書内の照合先 |
| --- | --- |
| `--asset` | `metadata.component.name` |
| `--build` | `metadata.component.version` の文字列。先頭ゼロも区別する |
| `--artifact` | `sha256:` に続けて、唯一の `SHA-256` の `content` を小文字 64 桁で指定する |

- 対象は `application` または `container`。文書の `serialNumber` は UUID URN、`version` は正整数。`metadata.tools.components` に生成アプリケーション 1 件の名前と版、`metadata.timestamp` に生成日時を指定する。
- `components` は明示する。`library` または `application` ごとに一意な `bom-ref` と一意な版付き purl、名前、版が必要。単純な `pkg:種類/名前@版` と名前空間付きの形式を扱う。エスケープや修飾子、範囲指定、名前だけの推測照合には対応しない。任意の CPE は名前と版が一致する簡単なアプリケーション用 CPE 2.3 に限定し、照合キーには使わない。
- 文書内の `vulnerabilities` は `source.name`、正規の CVE、`affects[].ref` を使う。別に渡す合成フィードは上記の形式で、版付き purl の完全一致だけを採用する。フィードは配布単位ごとに渡す。更新周期は手動で、どちらの入力の更新でも再照合する。
- `--observed-at` はタイムゾーン付きの原観測日時。生成日時より前にできない。配布単位・入力種別・原観測日時が同じ再送は、状態と原文バイト列が同じ場合のみ既存の結果を返す。日時が異なる場合は別の観測。文書番号とフィード名は配布単位ごとに固定し、同じ版の完全報告に異なる原文を認めない。
- 観測時刻または版の古い入力は `stale` として履歴に残す。`partial` は検証できた部分報告を保存する。`failed` と `missing` は空の標準入力で記録する。いずれも以前の検出を解消しない。不正な入力は書き込まず、失敗の記録が必要なら `failed` を明示する。
- 欠落中に遅れて届いた報告でも、出典と最大の版を履歴から確認する。例えば 5 時の欠落後に 4 時観測の第 3 版が届けば、6 時に第 2 版を受け取っても欠落のままとする。第 3 版以降の正当な完全報告を新たに観測すると照合を再開する。部分報告から完全報告に移るときも、同じ版または上位版の生成日時が既知の最大版の生成日時より前なら受け付けない。
- 第 1 版を 5 時に観測した後、4 時観測の第 3 版が遅れて届いた場合、現況は `unknown` になる。第 1 版は既に古く、第 3 版は観測時刻が古いため、どちらも再照合に使わない。最初に記録した出典からの変更や、同じ版の生成日時の逆転が旧履歴に残っている場合も、矛盾する報告は現況から除く。過去の取り込み結果と検出は保持する。
- `--current` の `null` は不明。完全な空配列と、文書・フィードそれぞれで照合済みの 0 件を区別する。文書内の `vulnerabilities` の省略は指摘 0 件の証拠にならない。

## 根拠と判断

同じ DB に複数の CLI から同時に書く場合、取り込み用の接続は SQLite のロック競合ごとに最大 2 秒待機する。待機後も競合が続く場合や、ファイルが SQLite 形式でない場合はエラーで終了する。初期化に失敗した場合は、対象の基本スキーマとセキュリティスキーマのどちらで止まったかを固定文言で示す。パスや入力値、SQL文はエラーに含めない。競合時には他の書き込みが終了したことを確認し、再送前に `--history` で対象の観測日時と記録を確認する。

`run_id` から原観測の取得状態・対象・原文の SHA-256・文書やフィードの版・部品を確認できる。`peer_run_id` は併用した完全報告を指す。履歴を比較すると追加・削除・版の変更・再収録を追える。原文自体は保存しない。観測記録、資産、検出、監査イベントは同じトランザクションで保存する。

文書由来の `cyclonedx`、別途照合した `sbom_feed`、Trivy などの検出は同じ CVE でも別々に残る。共通 Finding の `installed_version` は構成表の記録版。実際の配備や影響を示す証拠には使わない。誤検出の疑いは出典と配布単位ごとに調査し、ローカルの判断を他の検出へ伝播させない。更新後の不掲載や空報告で既存の検出を自動解消しない。
