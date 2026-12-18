//go:build !windows

package main

import "errors"

var errStartupUnsupported = errors.New("ログイン時の自動起動設定は Windows 版で利用できます")

func localStartup(_, _ string) (startupControl, error) {
	return nil, errStartupUnsupported
}

func openStartupSettings() error {
	return errStartupUnsupported
}
