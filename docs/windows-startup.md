# Windows でサインイン時に起動する

自動起動は初期状態では未登録です。セットアップ、通常起動、更新だけでは登録しません。この操作は実行する Windows ユーザーのみに適用します。

## 登録する前に

正式版の `dependabot-alert-notice.exe` と `config.yaml` を同じ常用フォルダーに置き、そのフォルダーで通常起動できることを確認します。初回は `.\dependabot-alert-notice.exe --setup` で設定できます。

- 管理者権限は不要です。通常の権限で、ローカルの固定ドライブ上のフォルダーを使います。ダウンロード先、一時フォルダー、リンク経由の配置、開発版、Trial 版は登録できません。
- サインイン時は実行ファイルのフォルダーが作業ディレクトリになります。相対パスの DB はこのフォルダーが基準です。普段の起動先や設定ファイルが異なる場合は、データの保存先を確認してから利用してください。
- 通常起動と同じ監視、通知、更新処理が動作します。現在のターミナルで一時設定した環境変数は登録しません。必要な認証情報と権限はサインイン後のユーザー環境で用意してください。

## 状態確認、登録、解除

アプリのフォルダーで PowerShell を開き、必要なコマンドを1つずつ実行します。

| 操作 | コマンド |
| --- | --- |
| アプリによる登録を確認 | `.\dependabot-alert-notice.exe startup status` |
| 登録する | `.\dependabot-alert-notice.exe startup enable` |
| Windows の「アプリ」→「スタートアップ」を開く | `.\dependabot-alert-notice.exe startup settings` |
| 登録を解除する | `.\dependabot-alert-notice.exe startup disable` |

登録と解除では、確認ダイアログに表示される実行ファイルを確認してください。「はい」を選んだ場合だけ変更します。既定は「いいえ」です。すでに目的の登録状態なら変更せず、状態を表示します。解除しても実行中のアプリは終了しません。

`status` はこのアプリの登録を確認します。Windows のスタートアップ設定、組織のポリシーなどで実行が制限されている場合があります。登録済みでも起動しない場合は `startup settings` を開き、Windows 側の状態を確認してください。アプリは Windows 側の無効化を上書きしません。

ファイルの移動や削除の前に解除してください。同名の別の登録や移動前のパスが残っている場合は変更しません。移動前のアプリが使える場合はそちらから解除してください。使えない場合は Windows のスタートアップ設定から無効にできます。

## 仕組みと確認範囲

現在のユーザーの `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run` に、`DevSecOps Console` という名前で、実行ファイルの絶対パスと固定引数 `startup launch` を記録します。Windows のコマンド長制限は260文字です。起動時には自分の登録と配置を再確認し、通常のコンソールで起動します。登録からの起動時に Windows が起動を遅らせることがあります。管理画面から登録や解除はできません。

`go test . -run '^TestStartup' -count=1` はテスト用の登録先で、未登録・取消・登録・解除・別の登録との衝突・登録後の確認・起動時の分岐を検証します。Windows の設定を実際に変更しません。

実機での受け入れ確認は専用のテスト環境で、未登録の確認、登録の取消、登録とサインイン後の起動、設定画面からの無効化、登録の解除と再サインイン後の未起動を個別に確認します。初回セットアップ、タスクトレイ、旧版データ引き継ぎの確認は別項目です。

## Microsoft の資料

- [Run と RunOnce の仕組みと長さの制限](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)
- [Windows 設定の起動先と ms-settings:startupapps](https://learn.microsoft.com/windows/apps/develop/launch/launch-settings-app)
- [Windows でスタートアップ アプリケーションを構成する](https://support.microsoft.com/ja-jp/windows/experience/startup-boot/configure-startup-applications-in-windows)
