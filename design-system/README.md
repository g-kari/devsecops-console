# DevSecOps Console デザインシステム

[Storybook のデザインガイド](https://devsecops-console-design.0g0.xyz/?path=/story/guide--overview) から設計原則、文章、部品、画面例を参照できます。ガイド本文は [DESIGN.md](../DESIGN.md) と共有します。main の関連変更を Workers Builds でビルドし、storybook-static のみ配信します。

Go の Web 画面と同じ CSS を読み込み、配色、文字、フォーム、一覧などを Storybook で確認できます。サンプルには架空のデータを使います。アプリの起動や外部サービスへの接続は不要です。

公開版の用例では、閲覧者が自分で入力や選択を試せるように自動操作を止めています。操作を伴う `play` は `stories/interaction.js` の `interaction` で包んでください。開発時と Vitest では自動実行します。静的ビルドでは `iframe.html` の URL に `&runInteractions=1` を追加すると再生できます。`test/manual-preview.js` で通常表示と自動操作の両方を検査します。

## Material Design 3 の適用

アプリ全体で `internal/web/templates/layout.html` の CSS を共有します。外部フォントや UI ライブラリの読み込みは不要です。

- 主操作には primary、現在の移動先には secondary-container を使います。選択状態は太字と aria-current でも示します。
- ホームは幅に応じて指標を折り返し、検出は一覧と詳細、設定は項目の移動と編集領域に分けます。狭い画面では既存の段階移動とメニューを維持します。
- 明暗テーマ、OS 連動、文字サイズ、密度を組み合わせて確認します。文字は 4.5 対 1 以上、操作境界とフォーカスは 3 対 1 以上を目標に、代表的な色の組み合わせを `node --test design-system/test/contrast.test.js` で検証します。

## 起動

[Storybook の動作要件](https://storybook.js.org/docs/get-started/install)に合わせて Node.js 24 LTS と npm 10 以上を使います。リポジトリのルートから実行してください。

```sh
cd design-system
npm ci
npm run storybook
```

[ローカルの Storybook](http://127.0.0.1:6006/) を開きます。Go の配布物に Node.js や Storybook は含まれません。

## 確認の流れ

1. **基礎 → 配色と文字** で、本文、補足、入力欄、操作、警告の見分けやすさを確認します。ツールバーの配色を「端末に合わせる」「ライト」「ダーク」に切り替えます。
2. **部品** でフォーカス、選択、無効、エラーなどの状態を確認します。Tab と Shift+Tab で操作順を確認し、色を消してもラベルや記号で状態を区別できるかを見ます。
3. **画面例** で表示幅を 320、390、768、1440px に切り替えます。文字を拡大したときに、説明や主要な操作が見切れないかを確認します。
4. **Accessibility** パネルで axe の検査結果を確認します。自動判定できなかった項目、読み上げ順、入力エラーからの復帰は手動で確認してください。

[配色ツールバー](https://storybook.js.org/docs/essentials/toolbars-and-globals)・[表示幅](https://storybook.js.org/docs/essentials/viewport)・[アクセシビリティ検査](https://storybook.js.org/docs/writing-tests/accessibility-testing) の詳細は Storybook の公式資料にあります。

### 対応一覧の操作

**画面例 → 対応一覧 → 対応判断と配備記録** は、最初の作業と配備記録を開いた状態で表示します。「元の記録」を選ぶと右に詳細が開き、画面に収まらない左側の列は順に隠れます。幅を変えながら、右端の「戻る」で元の操作にフォーカスが戻ることを確認してください。「観点の切り替え」では検索と絞り込みの後に作業を開き、一覧に戻っても条件と選択行が保たれるかを確認できます。

配備版は未確認の例です。検出元の版や修正版と区別して表示します。Storybook 内の移動はサンプルデータだけで再現しており、実際の配備先や外部ツールには接続しません。

## 変更するとき

- 共通の色・文字・間隔・部品のスタイルは [本体の layout.html](../internal/web/templates/layout.html) で管理します。`.storybook/preview.js` が先頭の `<style>` を使います。プレビューでは固定サイドバーの余白だけを調整します。
- 承認者の入力例は [settings.html](../internal/web/templates/settings.html) の `initMembers` をビルド時に取り込みます。`stories/members-plugin.js` が初期化関数を取得できない場合、ビルドは失敗します。保存処理や外部サービスには接続しません。
- `stories/*.stories.js` に通常状態、空、長い値、失敗など必要な状態を追加します。日本語のタイトルと一意の英数字 ID を付けます。操作できる例には `play` で期待する挙動を記述します。
- 入力値や Controls の値を表示するときは DOM の `textContent` または `value` を使います。本番データや認証情報は使用しません。

## 配色のテストとビルド

`design-system` ディレクトリで実行します。

```sh
npm test
npm run storybook -- --smoke-test --ci
npm run build-storybook
```

`npm test` は本体の配色変数を読み取り、ライトとダークで[通常の文字](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)が 4.5:1 以上、[入力欄の輪郭やフォーカス表示](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)が 3:1 以上かを調べます。背景や状態を追加したときは `test/contrast.test.js` に該当する色の組み合わせを追加してください。

`--smoke-test` で開発サーバーの起動を確認し、`npm run build-storybook` で静的ファイルを `storybook-static/` に出力します。生成物は Git の管理対象外です。これらのコマンドではブラウザ上の `play` や axe の検査を実行しません。実際に重なり合う色、拡大表示、キーボード操作は各ストーリーで確認します。

## ブラウザでの自動テスト

[Storybook の Vitest アドオン](https://storybook.js.org/docs/writing-tests/integrations/vitest-addon)を使って全ストーリーをライトとダークで実行します。操作例の `play` が失敗した場合や [axe が違反を検出した場合](https://storybook.js.org/docs/writing-tests/accessibility-testing)はテストが失敗します。Storybook の開発サーバーを別途起動する必要はありません。

同じコマンドで強制配色のブラウザー試験も実行します。明暗それぞれで色見本と表示中のトークン値が一致し、説明文はシステム配色、余白の棒は文字と同じ色になることを確認します。

既に Chrome がある Linux 環境では、`design-system` で次のように実行します。

```sh
CHROME_PATH="$(command -v google-chrome)" npm run test:stories
# build-storybook の後、設定用例の幅変更と入力保持を静的ビルドで検査
CHROME_PATH="$(command -v google-chrome)" node test/settings-resize.js
CHROME_PATH="$(command -v google-chrome)" node test/investigation-rail.js
CHROME_PATH="$(command -v google-chrome)" node test/manual-preview.js
```

Playwright の Chromium を使う場合は、初回にブラウザをインストールします。

```sh
npx playwright install chromium --only-shell
npm run test:stories
```

各テーマの対象ファイルを調べるには `npx vitest list --filesOnly` を使います。このコマンドだけではブラウザテストは実行されません。

## 用例を追加するとき

新しいストーリーの ID と日本語のリンク名を `stories/guide-links.js` の該当する見出しに追加します。見出しは `DESIGN.md` の第2レベルと揃えます。`npm run build-storybook` で先頭ページと配信対象の全用例を照合し、リンク切れ、重複、案内漏れがある場合は公開前に停止します。
