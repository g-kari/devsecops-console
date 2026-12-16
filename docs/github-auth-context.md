# GitHub authentication context

## GitHub App で指定リポジトリを監視する

GitHub.com 上の既存の GitHub App を使い、監視先ごとの Dependabot の読み取りと疎通確認を本体から直接行えます。このモードで監視するために GitHub CLI をインストールしたり、対話ログインしたりする必要はありません。

1. インストール済みの App に対象リポジトリの Metadata と Dependabot alerts の読み取りが既に許可されていることを確認します。本体は App 登録や権限の追加を行いません。
2. 本体を起動するローカル環境に次の3項目を設定します。サービスで起動する場合はそのプロセスの環境に設定します。秘密鍵はサービス実行ユーザーだけが読める場所に保管してください。
3. 本体を停止し、下の対話設定か YAML を使って対象ごとに所有者とリポジトリを指定します。再起動後、Web の「疎通テスト」でインストール先の確認と各対象の読み取り結果を個別に確認できます。このテストは設定済みの他の連携先も確認します。

```sh
./dependabot-alert-notice --setup-github-app --config config.yaml
```

対話設定はオフラインで行います。鍵ファイルを開かず、GitHub CLI のパスも尋ねません。`owner/*` を使っている場合は対象を `owner/repo` ごとに指定してください。既存の除外は対象を個別に指定し直しても維持します。保存を確認すると GitHub App モードに切り替わり、従来の `token_env` と `expected_login` の指定が外れ、承認・却下が無効になります。中止すると設定は変更されません。通常の `--setup` は既存の認証方式を維持します。

| 起動時の環境変数 | 内容 |
| --- | --- |
| `DEVSECOPS_GITHUB_APP_ID` | GitHub App の数値 ID |
| `DEVSECOPS_GITHUB_APP_INSTALLATION_ID` | 対象アカウントのインストール ID |
| `DEVSECOPS_GITHUB_APP_PRIVATE_KEY_FILE` | RSA 秘密鍵ファイルの絶対パス。暗号化されていない PEM 形式の PKCS#1 または PKCS#8、2048 ビット以上 |

```yaml
github_auth:
  mode: github_app
targets:
  - owner: example
    repo: portal
  - owner: example
    repo: worker
```

1プロセスにつき1インストールに対応します。`host` を指定する場合は `github.com` のみ使用できます。`token_env` と `expected_login` は併用できません。`owner` だけの指定による列挙、PR マージ、リリース更新はこのモードでは利用できません。配布やインストール時のスクリプトで使う CLI は別です。

本体は起動時の鍵で短時間だけ有効な JWT に署名し、対象アカウントと App ID を照合します。初回の読み取り時に、そのリポジトリ1件に限った読み取り用トークンを取得します。トークンの通常の有効期間は1時間です。残り5分以内になると次の読み取り時に更新します。鍵の内容、パス、JWT、トークンは Web の入力・表示や設定ファイルへの保存の対象外です。鍵の差し替え後は本体を再起動してください。

認証やページの取得に失敗した場合、別アカウントへの切り替えや取得済み範囲だけでの解消判定は行いません。権限やインストール先、起動環境、端末の時刻を確認してください。更新情報の補足など任意のメタデータにアクセスできない場合、その情報は空欄のままになります。

GitHub 公式の [App 認証](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation)、[JWT の要件](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app)、[インストール用トークンの範囲指定](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app)、[リポジトリごとの読み取り権限](https://docs.github.com/en/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository) を参照してください。

## GitHub CLI authentication context

The application can select GitHub authentication independently of the account
currently active in an interactive console. This covers Dependabot reads, metadata,
GraphQL, PR lookup and merge, connectivity checks, and manual/periodic release updates.
It does not change GitHub account permissions or the existing approval/repository policy.

## Explicit mode

Use a credential already supplied to the application's process environment. Store
only its environment-variable **name**, not the token value, in the configuration:

```yaml
github_auth:
  mode: token_env
  host: github.com
  token_env: SECURITY_NOTICE_GITHUB_TOKEN
  expected_login: your-existing-login # Optional; user tokens only.
```

The CLI modes do not issue, extract, refresh, save or register credentials. It
does not run `gh auth login`, `gh auth switch` or `gh auth token`. This change does
not add a token-entry screen or copy an interactive shell's credential into a service.
The service and interactive app must each already receive the selected environment
variable from their authorized launch environment. Restart after changing it.

Each operation freezes the selected token, executable and child environment. A
missing, empty, ambiguous or malformed selected token is an error; there is no
fallback to another console account. The child receives only a bounded platform/
network environment plus the selected GitHub credential, never Slack or AI tokens.
Shared GH host/debug/config variables are not inherited. A private temporary gh
configuration directory and neutral working directory are removed after the command.
Executable paths are pinned before changing directories. Bare executable names are
resolved only from captured absolute PATH entries; an explicit relative `gh_path`
is resolved against the app's original working directory.

Only the application's existing command shapes are accepted. API endpoints and
repository names are validated, API calls use `--hostname github.com`, and repository
operations use a qualified GitHub.com repository. Foreign hosts, PR URLs, alternate
host/repository flags, credential headers, authentication and extension commands are
rejected before execution. This first version does not support GitHub Enterprise hosts.
GraphQL accepts only the fixed Dependabot update read query with validated owner and
repository names. Arbitrary queries, mutations and additional request bodies are rejected.

When `expected_login` is supplied, the same frozen credential calls GitHub's `/user`
endpoint before each operation. A mismatch or unverifiable login stops the operation.
Cancellation and deadline errors remain detectable by callers during this check.
GitHub App installation tokens cannot generally establish a user login this way:
omit `expected_login` for them; no installation identity is inferred. Connectivity's
account probe also uses `/user` and can report an unverified login for such tokens
even when a repository operation is permitted. Fine-grained token permissions and
SSO authorization remain requirements of the already-provided credential.

Token values are absent from YAML, config/TUI/API responses, arguments, logs and error
messages. External failure output becomes bounded error categories. Success output
has the selected credential redacted before application parsing. `expected_login`
and the variable name are ordinary configuration metadata and can appear in settings.

## Compatibility mode

An absent `github_auth` block or `mode: inherited` preserves legacy CLI authentication
and prints a startup warning. Connectivity labels it **inherited**, not isolated.
Do not add `token_env`, `host` or `expected_login` to inherited mode. Keeping this mode
does **not** remove console-account dependence.

`--check-update` and `--update` now read the selected configuration as well. A missing
default `config.yaml` keeps legacy update compatibility with a warning. An explicitly
specified missing `--config` fails instead of falling back. `--update-gh-path` changes
the executable only; it does not override the selected authentication. Periodic
updates bind the same authentication snapshot for release lookup and download.

Setup/bootstrap shell scripts and release CI keep their existing separate workflows.
Claude/Codex authentication, repository/module names and release asset contracts are
unchanged. Synthetic tests do not contact GitHub, read real credentials or run `gh`.
