package web

import (
	"net"
	"net/netip"
)

// webHostSummary contains only fixed labels, never the configured or captured
// address itself. A configured binding is not evidence of actual exposure.
type webHostSummary struct {
	Configured string
	Startup    string
	Comparison string
}

type webHostClass struct {
	label string
	addr  netip.Addr
	known bool
}

func classifyWebHost(host string) webHostClass {
	switch host {
	case "":
		return webHostClass{label: "全インターフェース指定（空欄）", known: true}
	case "localhost":
		return webHostClass{label: "ローカル名指定（名前解決未確認）", known: true}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return webHostClass{label: "未確認（未対応の設定値）"}
	}
	if addr.Is4In6() {
		// Preserve the literal family distinction; do not infer actual socket
		// behavior or treat a mapped IPv6 address as an IPv4 configuration.
		return webHostClass{label: "IPv4射影IPv6指定", addr: addr, known: true}
	}
	family := "IPv6"
	if addr.Is4() {
		family = "IPv4"
	}
	label := "特定IP指定"
	switch {
	case addr.IsUnspecified():
		label = "全インターフェース指定"
	case addr.IsLoopback():
		label = "ループバックIP指定"
	}
	return webHostClass{label: label + "（" + family + "）", addr: addr, known: true}
}

// summarizeWebHost compares the saved host with the address captured during
// Server construction. It never resolves DNS, opens a listener or probes it.
func summarizeWebHost(configured, startupAddress string) webHostSummary {
	current := classifyWebHost(configured)
	startup := webHostClass{label: "未確認"}
	if host, _, err := net.SplitHostPort(startupAddress); err == nil {
		startup = classifyWebHost(host)
	}
	out := webHostSummary{
		Configured: current.label,
		Startup:    startup.label,
		Comparison: "ホスト設定の差分は未確認",
	}
	if current.known && startup.known {
		if current == startup {
			out.Comparison = "ホスト設定の差分なし"
		} else {
			out.Comparison = "ホスト設定の反映には再起動が必要です。"
		}
	}
	return out
}
