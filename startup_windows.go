package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Only the current user's visible, named Startup entry is managed here.
// Never modify the Windows user's separate Startup Apps approval setting.
const startupKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const startupName = "DevSecOps Console"

type windowsStartup struct {
	exe     string
	command string
}

func localStartup(exe, build string) (startupControl, error) {
	command, err := startupCommand(exe, build)
	if err != nil {
		return nil, fmt.Errorf("登録内容の確認: %w", err)
	}
	return windowsStartup{exe: exe, command: command}, nil
}

func (app windowsStartup) checkInstall() error {
	if windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("管理者として実行せず、通常のユーザー権限で操作してください")
	}
	volume := filepath.VolumeName(app.exe)
	if len(volume) != 2 || volume[1] != ':' {
		return errors.New("ローカルの固定ドライブに配置してください")
	}
	root, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return errors.New("ローカルの固定ドライブに配置してください")
	}
	downloads, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0)
	if err != nil {
		return fmt.Errorf("ダウンロードフォルダーの確認: %w", err)
	}
	for _, folder := range []string{downloads, os.TempDir()} {
		rel, err := filepath.Rel(folder, app.exe)
		if err == nil && filepath.IsLocal(rel) {
			return errors.New("ダウンロード先や一時フォルダーから、常用するフォルダーへ移してください")
		}
	}
	path := filepath.Join(filepath.Dir(app.exe), "config.yaml")
	for _, name := range []string{app.exe, path} {
		info, err := os.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("配布ファイルと同じフォルダーに config.yaml を用意してください")
		}
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil || !strings.EqualFold(resolved, name) {
			return errors.New("リンクを経由しないローカルの配置先が必要です")
		}
	}
	if _, err := config.Load(path); err != nil {
		return errors.New("配置先の config.yaml を読み込めません。通常起動で設定を確認してください")
	}
	return nil
}

func (app windowsStartup) prepareLaunch() error {
	return os.Chdir(filepath.Dir(app.exe))
}

func (app windowsStartup) state() (startupState, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, startupKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return startupAbsent, nil
	}
	if err != nil {
		return startupConflict, fmt.Errorf("ユーザーの登録一覧を開く: %w", err)
	}
	defer func() { _ = key.Close() }()
	return app.inspect(key)
}

func (app windowsStartup) inspect(key registry.Key) (startupState, error) {
	// Compare the complete REG_SZ including its terminator. An empty value,
	// another type or trailing content belongs to someone else.
	var buf [522]byte
	n, kind, err := key.GetValue(startupName, buf[:])
	switch {
	case errors.Is(err, registry.ErrNotExist):
		return startupAbsent, nil
	case errors.Is(err, registry.ErrShortBuffer):
		return startupConflict, nil
	case err != nil:
		return startupConflict, fmt.Errorf("登録内容の読み取り: %w", err)
	}
	if kind != registry.SZ {
		return startupConflict, nil
	}
	if !matchesStartupRegistration(app.command, buf[:n]) {
		return startupConflict, nil
	}
	return startupRegistered, nil
}

func (app windowsStartup) confirm(enable bool) (bool, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false, errors.New("通常のユーザー権限で操作してください")
	}
	prompt := "このユーザーの自動起動登録を解除しますか？\n現在実行中のアプリは終了しません。"
	if enable {
		prompt = "次回以降の Windows サインイン時にこのアプリを起動しますか？\n現在のユーザーだけが対象です。同じフォルダーの config.yaml で通常起動し、設定済みの監視や通知を開始します。"
	}
	body, err := windows.UTF16PtrFromString(prompt + "\n\n" + app.exe)
	if err != nil {
		return false, fmt.Errorf("確認内容の準備: %w", err)
	}
	title, err := windows.UTF16PtrFromString(startupName + " — ログイン時の自動起動")
	if err != nil {
		return false, fmt.Errorf("確認画面の準備: %w", err)
	}
	const idYes = 6
	answer, err := windows.MessageBox(0, body, title, windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONQUESTION)
	if err != nil {
		return false, fmt.Errorf("確認画面の表示: %w", err)
	}
	return answer == idYes, nil
}

func (app windowsStartup) change(enable bool) error {
	var key registry.Key
	var err error
	const access = registry.QUERY_VALUE | registry.SET_VALUE
	if enable {
		if err := app.checkInstall(); err != nil {
			return fmt.Errorf("登録先の再確認: %w", err)
		}
		key, _, err = registry.CreateKey(registry.CURRENT_USER, startupKey, access)
	} else {
		key, err = registry.OpenKey(registry.CURRENT_USER, startupKey, access)
	}
	if err != nil {
		return fmt.Errorf("自動起動の登録先を開く: %w", err)
	}
	defer func() { _ = key.Close() }()
	// A user or installer may have changed the value during confirmation.
	current, err := app.inspect(key)
	if err != nil {
		return fmt.Errorf("登録内容の再確認: %w", err)
	}
	switch {
	case enable && current == startupAbsent:
		return key.SetStringValue(startupName, app.command)
	case !enable && current == startupRegistered:
		return key.DeleteValue(startupName)
	default:
		return errors.New("確認中に登録状態が変わりました。操作を中止しました")
	}
}

func openStartupSettings() error {
	uri, err := windows.UTF16PtrFromString("ms-settings:startupapps")
	if err != nil {
		return fmt.Errorf("スタートアップ設定の準備: %w", err)
	}
	if err := windows.ShellExecute(0, nil, uri, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("「設定」から「アプリ」→「スタートアップ」を開いてください: %w", err)
	}
	return nil
}
