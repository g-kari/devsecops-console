# 公開ロードマップ：外部の一次資料

公開Siteの根拠リンクは既存の許可されたGitHub URL等に制限されているため、外部公式資料はこの参照文書に保存して工程からリンクする。資料を削除したり、Siteのリンク許可条件を緩和したりしない。

## Cloudflare Worker Deployments

- [List Worker Deployments](https://developers.cloudflare.com/api/workers/deployments/methods/list/)
- [Find the commit for a deployed version](https://developers.cloudflare.com/workers/ci-cd/builds/api-reference/#find-the-commit-for-a-deployed-version)

K451: 実配備の全version IDと設定上の配分率を先に観測し、コミットの照合は別工程。対応する証拠が取得できなければコミットは未確認とする。Releaseや最新buildで代用しない。現在の許可範囲内の読み取りを前提とし、新たな資格情報や権限はこの工程では追加しない。

## Trivy Client Server

- [Trivy Client/Server mode](https://trivy.dev/docs/latest/guide/references/modes/client-server/)

K453: 管理者が明示的に設定した自身の依存パッケージ・成果物・SBOMの静的検査を、既存の報告取込・検出元別管理に接続する。初期受入は合成データで行い、設定済み／未検査／検査失敗／正常ゼロ件を区別する。

この文書は実装や本番受入の完了を示さない。
