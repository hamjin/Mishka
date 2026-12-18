package main

import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	Const "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/tproxy"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/sagernet/netlink"
	"mishka_core/embedctx"
)

// 只有独立 runner 构造此对象。VPN 的 JNI 请求无法启用自动路由或特权监听。
type rootRuntime struct {
	AppUID       uint32
	Device       string
	Jumbo        bool
	IPv6         bool
	IncludeUID   []uint32
	ExcludeUID   []uint32
	RouteExclude []netip.Prefix
	Table        int
	RuleIndex    int
	TproxyPort   int
	DNSPort      int
	GeoDir       string
	dns          *rootDNSServer
	listeners    []io.Closer
}

func (root *rootRuntime) configure(raw *config.RawConfig, tun vpnTunRequest) {
	raw.DNS.IPv6 = root.IPv6
	raw.DNS.Listen = ""
	raw.TProxyPort = root.TproxyPort
	if root.Device == "" {
		return
	}
	stack, ok := Const.StackTypeMapping[strings.ToLower(tun.Stack)]
	if !ok {
		stack = Const.TunSystem
	}
	// Enable 会让 executor 提前创建 TUN 并占用自动选网卡的监听器。这里只提供解析参数。
	raw.Tun = config.RawTun{
		Device: root.Device, Stack: stack,
		AutoRoute: true, AutoDetectInterface: true,
		IPRoute2TableIndex: root.Table, IPRoute2RuleIndex: root.RuleIndex,
		IncludeUID: root.IncludeUID, ExcludeUID: root.ExcludeUID,
		RouteExcludeAddress: root.RouteExclude, MTU: 1500,
		DNSHijack: []string{"0.0.0.0:53"},
	}
	if root.IPv6 {
		raw.Tun.Inet6Address = []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")}
		raw.Tun.DNSHijack = append(raw.Tun.DNSHijack, "[::]:53")
	}
	if root.Jumbo {
		raw.Tun.MTU, raw.Tun.GSO, raw.Tun.GSOMaxSize = tun.MTU, true, 65535
	}
}

// sing-tun 启动时按优先级清理既有规则。另一条 TUN 仍占用同一张表时，
// 即使稍后因控制端口冲突而启动失败，也会破坏对方的转发。
func (root *rootRuntime) checkTunTable() error {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: root.Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("check ROOT TUN routing table %d: %w", root.Table, err)
	}
	if len(routes) != 0 {
		return fmt.Errorf("ROOT TUN routing table %d already in use", root.Table)
	}
	return nil
}

func (root *rootRuntime) listen() error {
	if root.TproxyPort != 0 {
		hosts := []string{"127.0.0.1"}
		if root.IPv6 {
			hosts = append(hosts, "::1")
		}
		for _, host := range hosts {
			addr := net.JoinHostPort(host, fmt.Sprint(root.TproxyPort))
			tcp, err := tproxy.New(addr, tunnel.Tunnel)
			if err != nil {
				return fmt.Errorf("TPROXY TCP %s: %w", addr, err)
			}
			root.listeners = append(root.listeners, tcp)
			udp, err := tproxy.NewUDP(addr, tunnel.Tunnel)
			if err != nil {
				return fmt.Errorf("TPROXY UDP %s: %w", addr, err)
			}
			root.listeners = append(root.listeners, udp)
		}
	}
	server, err := startRootDNS(root.DNSPort)
	if err != nil {
		return err
	}
	registerRootDNS(server)
	root.dns = server
	return nil
}

func (root *rootRuntime) close() {
	if root.dns != nil {
		root.dns.Close()
	}
	for _, listener := range root.listeners {
		_ = listener.Close()
	}
}

func updateRootNetwork(w http.ResponseWriter, r *http.Request) {
	var network struct {
		Handle  int64
		Servers []string
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&network); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := updateNetwork(network.Servers, network.Handle, nil); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

//export mihomoEntry
func mihomoEntry(argc C.int, argv **C.char) C.int {
	if argc != 2 || argv == nil || os.Getuid() != 0 || os.Getgid() != 3005 {
		return 2
	}
	dir := C.GoString(unsafe.Slice(argv, 2)[1])
	if err := runRoot(dir); err != nil {
		_ = os.WriteFile(filepath.Join(dir, "failure"), []byte(err.Error()), 0600)
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func runRoot(dir string) error {
	var request struct {
		Session vpnRequest
		Root    rootRuntime
	}
	// 密钥只在 app 私有请求里传递，不能出现在 argv 或 su 日志中。
	path := filepath.Join(dir, "request")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if err := json.Unmarshal(data, &request); err != nil {
		return err
	}
	root := &request.Root
	if root.AppUID == 0 || root.DNSPort < 1 || root.DNSPort > 65535 || (root.Device == "" && root.TproxyPort == 0) {
		return fmt.Errorf("invalid ROOT session")
	}
	Const.BundledGeoDir = root.GeoDir
	resolver.DisableIPv6 = false
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	s := &vpnSession{ctx: ctx, cancel: cancel, root: root, started: true, networkVersion: networkVersion()}
	defer s.stop()
	embedctx.Set(ctx)
	stopReporting := embedctx.StartReporting(func(stage int, detail string, current, total int) {
		data, _ := json.Marshal(struct {
			Stage          int
			Detail         string
			Current, Total int
		}{stage, detail, current, total})
		_ = os.WriteFile(filepath.Join(dir, "progress"), data, 0600)
	})
	secret, err := s.startCore(request.Session, 0)
	stopReporting()
	if err != nil {
		return err
	}
	result, err := json.Marshal(map[string]any{
		"secret": secret, "profileEgress": s.profileEgress, "trustCertificates": append([]string{}, s.cfg.TLS.CustomTrustCert...),
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ready.part"), result, 0600); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(dir, "ready.part"), filepath.Join(dir, "ready")); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-root.dns.errors:
		return err
	case <-s.controller.done:
		return fmt.Errorf("ROOT controller stopped")
	}
}
