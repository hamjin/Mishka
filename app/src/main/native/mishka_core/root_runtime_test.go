package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/metacubex/mihomo/config"
	Const "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
	"mishka_core/embedctx"
)

func TestRootTunUsesAppUIDsWithoutAndroidPackageLookup(t *testing.T) {
	var root rootRuntime
	err := json.Unmarshal([]byte(`{"appUid":10001,"device":"Mishka","jumbo":true,"ipv6":true,
        "includeUid":[10002],"excludeUid":[],"routeExclude":["10.0.0.0/8"],
        "table":2022,"ruleIndex":9000,"tproxyPort":7895,"dnsPort":15353}`), &root)
	if err != nil {
		t.Fatal(err)
	}
	raw := config.DefaultRawConfig()
	root.configure(raw, vpnTunRequest{Stack: "gvisor", MTU: 9000})
	tun := raw.Tun
	if tun.Enable || !tun.AutoRoute || !tun.AutoDetectInterface || tun.FileDescriptor != 0 || tun.Device != "Mishka" || tun.Stack != Const.TunGvisor {
		t.Fatalf("unexpected TUN settings: %+v", tun)
	}
	if !slices.Equal(tun.IncludeUID, []uint32{10002}) || len(tun.ExcludeUID) != 0 ||
		!slices.Contains(tun.RouteExcludeAddress, netip.MustParsePrefix("10.0.0.0/8")) || !tun.GSO || tun.MTU != 9000 ||
		tun.IPRoute2RuleIndex != 9000 || tun.IPRoute2TableIndex != 2022 || len(tun.Inet6Address) == 0 {
		t.Fatalf("unexpected routing settings: %+v", tun)
	}
	if root.DNSPort != 15353 || raw.TProxyPort != 7895 || root.AppUID != 10001 {
		t.Fatal("lost ROOT launch parameters")
	}
	root.IncludeUID = nil
	root.ExcludeUID = []uint32{0, root.AppUID, 10002}
	root.configure(raw, vpnTunRequest{Stack: "mips", MTU: 9000})
	if len(raw.Tun.IncludeUID) != 0 || !slices.Equal(raw.Tun.ExcludeUID, root.ExcludeUID) {
		t.Fatalf("unexpected deny list: %+v", raw.Tun)
	}
}

func TestRootTproxyKeepsTunDisabled(t *testing.T) {
	raw, err := compileRaw([]byte("proxies: [{name: local, type: direct}]\ntun: {enable: true, auto-route: true}\ndns: {listen: ':53'}"), nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := rootRuntime{TproxyPort: 7895}
	root.configure(raw, vpnTunRequest{})
	if raw.Tun.Enable || raw.Tun.AutoRoute || raw.TProxyPort != 7895 || raw.DNS.Listen != "" || raw.DNS.IPv6 || !raw.DNS.Enable {
		t.Fatal("profile captured a host-owned inbound or lost default DNS")
	}
}

func TestSessionOwnsTunBeforeExecutorAppliesConfig(t *testing.T) {
	for _, tt := range []struct {
		name string
		root *rootRuntime
		fd   int
		want bool
	}{
		{"ROOT TUN", &rootRuntime{Device: "Mishka", Table: 2022, RuleIndex: 9000}, 0, true},
		{"ROOT TPROXY", &rootRuntime{TproxyPort: 7895}, 0, false},
		{"VPN", nil, 42, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			previous := Const.Path.HomeDir()
			Const.SetHomeDir(dir)
			t.Cleanup(func() { resetProfileCache(); Const.SetHomeDir(previous) })
			raw, err := compileRaw([]byte("proxies: [{name: local, type: direct}]\ntun: {enable: true, auto-route: true}"), nil, dir)
			if err != nil {
				t.Fatal(err)
			}
			if tt.root != nil {
				tt.root.configure(raw, vpnTunRequest{Stack: "mips"})
			}
			cfg, err := config.ParseRawConfig(raw)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			embedctx.Set(ctx)
			s := vpnSession{root: tt.root, ctx: ctx, cancel: cancel, started: true, cfg: cfg}
			defer s.stop()
			opts := s.sessionTun(cfg.General.Tun, tt.fd)
			if cfg.General.Tun.Enable || cfg.General.Tun.FileDescriptor != 0 || opts.Enable != tt.want || opts.FileDescriptor != tt.fd {
				t.Fatalf("executor TUN enabled=%v, session TUN=%+v", cfg.General.Tun.Enable, opts)
			}
			if tt.root != nil && tt.want && (!opts.AutoDetectInterface || !opts.AutoRoute || opts.Device != tt.root.Device) {
				t.Fatalf("lost ROOT TUN options: %+v", opts)
			}
			if err := s.applyConfig(cfg, nil); err != nil {
				t.Fatal(err)
			}
			if listener.GetTunConf().Enable {
				t.Fatal("executor started a TUN before the session")
			}
		})
	}
}
