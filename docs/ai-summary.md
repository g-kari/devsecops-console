# AI の一次整理と公開資料の和訳・要約

## 保存済みの一次整理を読む

「対応一覧」から監視中の Dependabot 案件を開き、「AI の一次整理」を選びます。単独詳細では「AI の一次整理と担当者の確認事項」を開きます。保存した評価の想定影響、確認する利用条件、提案を、評価先・モデルと評価日時とともに表示します。配備版や公開範囲、検出元の記録は担当者が確認し、最終判断します。

リポジトリ、アラート番号、最新の観測内容、評価入力が一致する完了済みの結果だけを表示します。評価待ちや失敗、入力が変わった場合、旧評価で入力を確認できない場合はその旨を表示します。元のアラートへのリンクから評価と対応状況を確認できます。画面を開いても評価の新規実行や外部送信、承認、解消は行いません。

## 公開資料を手動で和訳・要約する

`ai` は明示的に実行したときだけ動く CLI です。通常起動での送信はありません。既存の [Hermes 評価設定](hermes-proxy-evaluator.md) を読み書きせず、通知、判断、承認、解消の状態を更新しません。生成した文は標準出力にだけ表示されます。Web の検出詳細への自動登録はありません。

## 接続先を確認する

本体を起動している端末の localhost で「設定」→「AI 接続先」を開きます。ローカルの Hermes と最大8件の OpenAI 互換サービスを使い分けられます。プロキシ経由や別端末からのアクセスは対象外です。環境変数の URL とキーは表示しません。接続テストまたはモデル一覧の取得を選んだときだけ問い合わせます。生成操作や自動評価は開始しません。

### この端末に保存する場合

環境変数とは別に1件登録できます。信頼する API のルート URL、モデル ID、キーを入力し「この端末に保存」を押します。3項目を一括で置き換えます。キーは毎回入力し、URL には含めないでください。HTTP とキーの省略はループバック IP のみです。保存や表示ではプロバイダーに問い合わせません。

「保存した設定を表示」で URL とモデルを確認できます。「保存先の接続テスト」は保存済みの接続先のモデル一覧を取得し、指定モデルの有無を確認します。生成権限は未確認です。同じ OS ユーザーで `ai models --provider saved` または `ai generate --provider saved --public < public.json` を使います。後者は保存したモデルを使い、明示した `--model` が優先されます。

Windows 資格情報マネージャー、macOS キーチェーン、Linux Secret Service を使用します。利用不可の場合は平文ファイルや他の接続先に切り替えません。「この端末の設定を削除」でアプリの1件だけを削除できます。

### モデルごとの実行手順

表示されたモデル名を開くと、その接続先とモデルを指定した macOS・Linux 用と Windows PowerShell 用のコマンドが表示されます。実行する場合は事前に公開資料だけの `public.json` を用意してください。

互換サービスの1件目は下記の変数、2〜8件目は `DEVSECOPS_AI_2_BASE_URL` と `DEVSECOPS_AI_2_API_KEY` の数字を置き換えてペアで設定します。解除は対象のペアを削除します。設定変更後は本体を再起動し、CLI では `--provider compatible-2` から `--provider compatible-8` を指定できます。

- `--provider hermes` はローカルの Hermes Proxy の既定 URL `http://127.0.0.1:8645/v1` を使います。プロキシの先で外部サービスが利用されるかは、その設定を確認してください。
- `--provider compatible` は環境変数 `DEVSECOPS_AI_BASE_URL` と `DEVSECOPS_AI_API_KEY` を使います。ベース URL は `https://your-provider.example/v1` のように API のルートまでを指定します。ループバック IP に限り HTTP とキーの省略を許可します。キーは実行環境から渡し、引数、資料、リポジトリには書かないでください。

```sh
./dependabot-alert-notice ai models --provider hermes
./dependabot-alert-notice ai models --provider compatible --json
```

必要な方を実行します。接続確認は `GET /models` だけです。原文の読み込みも生成も行いません。失敗時はリダイレクト、再送、別のサービスへの切り替えを行いません。モデル一覧を取得できても、チャット生成への対応は別途必要です。

## 公開資料を手動で渡す

次は架空の例です。出典と公開原文を確認し、UTF-8 の JSON 1件を 16 KiB 以内で `public.json` に保存します。識別番号と版は省略できます。

```json
{
  "source": "https://example.org/news",
  "original": "Sample is not affected. Status unknown.",
  "identifier": "CVE-2099-1234",
  "version": "1.2.3"
}
```

公開済みの内容だけであることを確認してから `--public` を付け、`MODEL_ID` を一覧の値に置き換えます。ログ、非公開の資産名、個人情報、認証情報を含めないでください。入力検査では公開範囲を判定できません。生成はサービスによって料金が発生します。

```sh
./dependabot-alert-notice ai generate --provider compatible --model MODEL_ID --public < public.json
```

Windows の PowerShell から標準入力を渡す場合は、ファイルの文字コードを保持するため次のように実行できます。

```powershell
cmd.exe /d /c ".\dependabot-alert-notice.exe ai generate --provider hermes --model MODEL_ID --public < public.json"
```

モデル一覧を再確認し、一致する場合のみ `POST /chat/completions` を1回実行します。送る資料は原文・識別番号・版だけです。出典 URL は原文に含めず `source` に指定してください。この項目は手元での表示専用で、URL の取得も行いません。接続確認は8秒、生成は60秒で打ち切り、各応答は 1 MiB まで読みます。

## 結果の確認

原文と出典、AI 生成の表示、生成日時（UTC）、接続先の種類、モデル、和訳、要約を併記します。`--json` で機械可読形式に切り替えられます。モデル名は応答で返された値を優先し、省略された場合は指定値を表示します。

両方の生成文について CVE・GHSA 番号、版、代表的な英語・日本語の否定や未確認の表現を照合します。応答形式が違う場合や照合できない場合は結果を表示しません。この検査では、否定がかかる対象の変化や、条件の取り違えを完全には判定できません。必ず原文と照らし合わせてください。

互換性の基準は OpenAI の [モデル一覧](https://developers.openai.com/api/reference/resources/models/methods/list) と [Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) です。生成には system と user のメッセージおよび非ストリーミング応答が必要です。モデルはメッセージ本文に `translation` と `summary` を持つ JSON オブジェクトを返す必要があります。
