package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

const startupUsage = "Windows ログイン時の自動起動（初期状態は未登録）\n  startup status    このアプリの登録を確認\n  startup enable    登録の確認画面を開く\n  startup disable   解除の確認画面を開く\n  startup settings  Windows のスタートアップ設定を開く"

const startupExecutable = "dependabot-alert-notice.exe"

var startupRelease = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

type startupState int

const (
	startupAbsent startupState = iota
	startupRegistered
	startupConflict
)

// No user-supplied executable, arguments, environment or working directory.
func startupCommand(exe, build string) (string, error) {
	if !startupRelease.MatchString(build) || !filepath.IsAbs(exe) || filepath.Clean(exe) != exe ||
		!strings.EqualFold(filepath.Base(exe), startupExecutable) || strings.ContainsAny(exe, "\"\r\n\x00") {
		return "", errors.New("自動起動には配置済みの正式版 dependabot-alert-notice.exe が必要です")
	}
	command := `"` + exe + `" startup launch`
	if len(utf16.Encode([]rune(command))) > 260 {
		return "", errors.New("自動起動の登録内容が260文字を超えます。短いパスに配置してください")
	}
	return command, nil
}

// Match the exact Windows string, including the one terminating NUL.
func matchesStartupRegistration(command string, data []byte) bool {
	var expected []byte
	for _, unit := range utf16.Encode([]rune(command + "\x00")) {
		expected = binary.LittleEndian.AppendUint16(expected, unit)
	}
	return bytes.Equal(expected, data)
}

type startupControl interface {
	state() (startupState, error)
	checkInstall() error
	confirm(enable bool) (bool, error)
	change(enable bool) error
	prepareLaunch() error
}

func processStartup(action string, app startupControl, out io.Writer) (bool, error) {
	current, err := app.state()
	if err != nil {
		return false, fmt.Errorf("自動起動の登録確認: %w", err)
	}
	if current == startupConflict {
		return false, errors.New("同名の別の登録があります。変更せずに終了します。startup settings で確認してください")
	}
	switch action {
	case "launch":
		if current != startupRegistered {
			return false, errors.New("自動起動は登録されていません")
		}
		if err := app.checkInstall(); err != nil {
			return false, fmt.Errorf("自動起動の確認: %w", err)
		}
		if err := app.prepareLaunch(); err != nil {
			return false, fmt.Errorf("起動先の準備: %w", err)
		}
		return true, nil
	case "enable", "disable":
		enable := action == "enable"
		if enable != (current == startupRegistered) {
			if enable {
				if err := app.checkInstall(); err != nil {
					return false, fmt.Errorf("自動起動の確認: %w", err)
				}
			}
			ok, err := app.confirm(enable)
			if err != nil {
				return false, fmt.Errorf("登録変更の確認: %w", err)
			}
			if !ok {
				_, err := fmt.Fprintln(out, "キャンセルしました。登録は変更していません。")
				return false, err
			}
			if err := app.change(enable); err != nil {
				return false, fmt.Errorf("自動起動の変更: %w", err)
			}
			current, err = app.state()
			if err != nil {
				return false, fmt.Errorf("変更後の登録確認: %w", err)
			}
			if current == startupConflict || (current == startupRegistered) != enable {
				return false, errors.New("登録の変更結果を確認できません。startup status で再確認してください")
			}
		}
	case "status":
	default:
		return false, errors.New("自動起動の操作が不正です")
	}
	label := "オフ（未登録）"
	if current == startupRegistered {
		label = "オン（登録あり）"
	}
	_, err = fmt.Fprintf(out, "このアプリの自動起動登録　%s\nWindows 側の許可状態は startup settings で確認してください。\n", label)
	return false, err
}

func runStartupCLI(args []string, out io.Writer) (bool, error) {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "--help" || args[0] == "-h")) {
		_, err := fmt.Fprintln(out, startupUsage)
		return false, err
	}
	if len(args) != 1 {
		return false, errors.New("自動起動の操作は1つだけ指定してください。startup --help を確認してください")
	}
	switch args[0] {
	case "settings":
		return false, openStartupSettings()
	case "enable", "disable", "status", "launch":
		exe, err := os.Executable()
		if err != nil {
			return false, fmt.Errorf("実行ファイルの確認: %w", err)
		}
		app, err := localStartup(exe, version)
		if err != nil {
			return false, fmt.Errorf("自動起動の対象確認: %w", err)
		}
		return processStartup(args[0], app, out)
	default:
		return false, errors.New("自動起動の操作が不正です。startup --help を確認してください")
	}
}
