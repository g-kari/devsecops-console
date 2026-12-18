# AWS のオフライン変換（KAZAMI-281）

`internal/adapter` は成功応答の JSON を形式別に受け取り、各リソースについて
`model.SecurityFinding` と出典の `AWSEvidence` を返す。[合成入力](testdata/aws) で検証する。
呼び出し側が本文と独立に決めた partition・account・region、取込 UUID、観測時刻を渡す。
認可や HTTP 成否を判定する機能、実 AWS への接続、イベント収集、DB・UI への書き込みは含まない。

| 関数 | 受け付ける応答 | 検出の識別 | 比較時刻 |
| --- | --- | --- | --- |
| `ParseASFF` | [Security Hub CSPM ASFF](https://docs.aws.amazon.com/securityhub/latest/userguide/asff-required-attributes.html) 2018-10-08 の GetFindings | ProductArn と Id。[GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/securityhub-integration.html) は検出 ARN と指定済みの GeneratorId を照合。[Inspector](https://docs.aws.amazon.com/inspector/latest/user/securityhub-integration.html) は inspector2 の検出 ARN | UpdatedAt |
| `ParseOCSF` | [Security Hub GetFindingsV2](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindingsV2.html) の [OCSF 1.6.0](../ocsf/README.md)。Inspector 2002 と GuardDuty 2004 | [metadata.product.uid と finding_info.uid](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_OcsfFindingIdentifier.html)。GuardDuty は完全な検出 ARN を要求し、uid_alt があれば末尾の ID と照合 | finding_info.modified_time / modified_time_dt をミリ秒で照合 |
| `ParseGuardDuty` | [GuardDuty GetFindings](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetFindings.html) の schemaVersion 2.0。EC2 の Instance のみ | 指定した detector、[service.detectorId](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_Service.html)、[arn と id](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_Finding.html) を照合 | updatedAt |

## 同一性と再配信

対象資産は EC2 インスタンス、ボリューム、ネットワークインターフェイス、修飾子なしの Lambda 関数に限定する。ASFF と OCSF ともに種別と ARN のサービス・リソース部分の一致を確認する。[OCSF の uid_alt](https://docs.aws.amazon.com/securityhub/latest/userguide/aws-extension-basic-attributes.html) がある場合は範囲内の ARN を必須とし、uid がその ARN または対応する短い ID と一致するときだけ同一資産として扱う。

- どの経路も対象範囲と検出元を識別に含める。ARN は partition と service を検査し、明示された account・region が必要な箇所で空欄や対象外の値を拒否する。グローバル資産は未対応。直接の GuardDuty は許可した範囲と検証済み EC2 instanceId から資産 ARN を組み立てる。検出・detector の ID は小文字 16 進 32 桁に限定する。
- 同じ ARN の資産は同じ Asset になる。GuardDuty の 3 経路は detector と検出 ARN を使った CanonicalKey で関連を示す。Finding と Observation は経路ごとに別々に残す。CVE は検出 ID に含めない。Inspector の検証済み CVE がちょうど 1 件のときだけ VulnerabilityID に写し、複数なら出典の配列に残す。
- 1 回につき 1〜16 ページ、計 8 MiB・500 検出、各ページ 2 MiB・100 検出まで。各検出は最大 32 資産・128 脆弱性。JSON の深さは 48、配列は 1,024 要素まで。重複キー、矛盾した識別、対象外の記録があれば全体を拒否する。
- 入力全体で同じ検出の同時刻の矛盾を先に調べ、最新の記録を資産別に展開する。同一実行の再配信は同じ Observation、新しい実行は同じ Finding に別 Observation を返す。比較できる範囲は渡したページ群に限る。過去の実行との永続的な照合や欠落による解消判定は行わない。
- `StaleBefore` を指定すると更新時刻がそれより古いものに `Stale` が付く。未指定時は鮮度未判定。HasMore はいずれかの入力にページ送りの印があったことだけを示す。空の結果も含め網羅性は保証しない。

## 状態と保存範囲

- ASFF の [必須項目](https://docs.aws.amazon.com/securityhub/latest/userguide/asff-required-attributes.html) のうち、作成日時 `CreatedAt` と生成元 `GeneratorId` の欠落・空値を拒否する。[Vulnerabilities の各要素](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_Vulnerability.html) には Id を要求し、null と CVE が混在した場合はページ群全体を拒否する。
- ASFF の [BatchUpdateFindings](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchUpdateFindings.html) は `UpdatedAt` を進めずに `Types` を変更できる。同じ時刻で分類の集合が異なるときは `TypeKey` を空にして `TypeAmbiguous` を立てる。再配信で一方の値に戻さず、新しい時刻の分類があればそれを採用する。資産や CVE の同時刻の矛盾は引き続き拒否する。

- ASFF の LOW〜CRITICAL、OCSF の severity_id 2〜5 は共通の low〜critical に対応する。OCSF の 6 は critical に寄せる。[GuardDuty の数値](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html) は 1〜3.9、4〜6.9、7〜8.9、9〜10 の順に割り当てる。それ以外は unknown。
- ASFF の ACTIVE で NEW / NOTIFIED、OCSF の [status_id](https://github.com/ocsf/ocsf-schema/blob/v1.6.0/events/findings/finding.json) 1 / 2、直接の GuardDuty の archived=false は active。ASFF の ACTIVE で SUPPRESSED / RESOLVED と OCSF の 3 / 4 は suppressed / resolved。アーカイブ、削除、未知は unknown。同一時刻で Security Hub の重要度やワークフローが割れた場合は該当項目を unknown に保つ。ローカル triage は常に初期値 new。
- ARN、検出 ID、detector、分類はダイジェストにする。自由記述、タグ、トークン、原文は出力・エラー・指紋に入れない。対象アカウントやリージョンは残るため匿名データとして公開しない。実 AWS の応答や対象リージョンでの利用可否は未検証。
