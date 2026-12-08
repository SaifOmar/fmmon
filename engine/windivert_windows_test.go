//go:build windows

package engine

import (
	"net"
	"os"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestWinDivertAddressLayout(t *testing.T) {
	var a winDivertAddress
	if got := unsafe.Sizeof(a); got != 80 {
		t.Fatalf("winDivertAddress size = %d, want 80", got)
	}
	if got := unsafe.Offsetof(a.Timestamp); got != 0 {
		t.Fatalf("Timestamp offset = %d, want 0", got)
	}
	if got := unsafe.Offsetof(a.Flags); got != 8 {
		t.Fatalf("Flags offset = %d, want 8", got)
	}
	if got := unsafe.Offsetof(a.Reserved2); got != 12 {
		t.Fatalf("Reserved2 offset = %d, want 12", got)
	}
	if got := unsafe.Offsetof(a.Data); got != 16 {
		t.Fatalf("Data offset = %d, want 16", got)
	}
}

func TestWinDivertDLLAndFilterCompilation(t *testing.T) {
	dllPath := resolveWinDivertDLLPath()
	if _, err := os.Stat(dllPath); err != nil {
		t.Skipf("WinDivert.dll not present at %s: %v", dllPath, err)
	}
	if err := checkWinDivert(); err != nil {
		t.Fatalf("checkWinDivert failed: %v", err)
	}
	if err := compileWinDivertFilter("ip", winDivertLayerNetworkForward); err != nil {
		t.Fatalf("compileWinDivertFilter(\"ip\") failed: %v", err)
	}
	if err := compileWinDivertFilter(hostSniffFilter(net.ParseIP("192.168.1.73")), winDivertLayerNetwork); err != nil {
		t.Fatalf("compileWinDivertFilter(hostSniffFilter) failed: %v", err)
	}
	if err := compileWinDivertFilter("definitely_invalid_field == 1", winDivertLayerNetworkForward); err == nil {
		t.Fatal("expected invalid filter compilation to fail")
	}
}

func TestWindowsPlatformHelpersDoNotPanic(t *testing.T) {
	if got := GetNetworkForwardState(nil); got != FORWARD_DROP {
		t.Fatalf("GetNetworkForwardState(nil) = %q, want %q", got, FORWARD_DROP)
	}
	if got := GetNetworkForwardState([]string{"", ""}); got != FORWARD_DROP {
		t.Fatalf("GetNetworkForwardState(empty) = %q, want %q", got, FORWARD_DROP)
	}
	if GetIpFwdState() {
		t.Fatal("GetIpFwdState before setup should be false")
	}

	gw := defaultGatewayIP(Device{})
	if gw == nil || gw.To4() == nil {
		t.Fatalf("defaultGatewayIP returned invalid IP: %v", gw)
	}

	d := &Device{IP: net.ParseIP("192.168.1.42").To4()}
	if err := setDeviceForwardBlock(d, true); err != nil || !d.Blocked {
		t.Fatalf("block failed: err=%v blocked=%v", err, d.Blocked)
	}
	if err := setDeviceForwardBlock(d, false); err != nil || d.Blocked {
		t.Fatalf("unblock failed: err=%v blocked=%v", err, d.Blocked)
	}

	eng := &Engine{
		Devices: Devices{
			Devices: DeviceMap{
				"dev": d,
			},
			TotalSent:     new(int64),
			TotalRecieved: new(int64),
			mu:            &sync.RWMutex{},
		},
	}
	if err := eng.RateLimitDevice("192.168.1.42", "down", 800); err != nil {
		t.Fatalf("RateLimitDevice apply failed: %v", err)
	}
	if d.DownRateLimit != 800 {
		t.Fatalf("DownRateLimit = %v, want 800", d.DownRateLimit)
	}
	if err := eng.RateLimitDevice("192.168.1.42", "down", 0); err != nil {
		t.Fatalf("RateLimitDevice clear failed: %v", err)
	}
	if d.DownRateLimit != 0 {
		t.Fatalf("DownRateLimit = %v, want 0", d.DownRateLimit)
	}

	shutdown(&Engine{})
}

func TestMibIpNetRow2Layout(t *testing.T) {
	var r mibIpNetRow2
	if got := unsafe.Sizeof(r); got != 88 {
		t.Fatalf("mibIpNetRow2 size = %d, want 88", got)
	}
	if got := unsafe.Offsetof(r.Address); got != 0 {
		t.Fatalf("Address offset = %d, want 0", got)
	}
	if got := unsafe.Offsetof(r.InterfaceIndex); got != 28 {
		t.Fatalf("InterfaceIndex offset = %d, want 28", got)
	}
	if got := unsafe.Offsetof(r.InterfaceLuid); got != 32 {
		t.Fatalf("InterfaceLuid offset = %d, want 32", got)
	}
	if got := unsafe.Offsetof(r.PhysicalAddress); got != 40 {
		t.Fatalf("PhysicalAddress offset = %d, want 40", got)
	}
	if got := unsafe.Offsetof(r.PhysicalAddressLength); got != 72 {
		t.Fatalf("PhysicalAddressLength offset = %d, want 72", got)
	}
	if got := unsafe.Offsetof(r.State); got != 76 {
		t.Fatalf("State offset = %d, want 76", got)
	}
	if got := unsafe.Offsetof(r.Flags); got != 80 {
		t.Fatalf("Flags offset = %d, want 80", got)
	}
	if got := unsafe.Offsetof(r.ReachabilityTime); got != 84 {
		t.Fatalf("ReachabilityTime offset = %d, want 84", got)
	}

	mac, _ := net.ParseMAC("14:89:cb:70:de:f9")
	row := makeIpNetRow2(9, net.ParseIP("192.168.1.1").To4(), mac)
	if row.Address[0] != 2 || row.Address[1] != 0 {
		t.Fatalf("AF_INET family bytes = %v, want [2 0]", row.Address[0:2])
	}
	if !net.IP(row.Address[4:8]).Equal(net.ParseIP("192.168.1.1")) {
		t.Fatalf("IPv4 address bytes = %v, want 192.168.1.1", row.Address[4:8])
	}
	if row.PhysicalAddressLength != 6 {
		t.Fatalf("PhysicalAddressLength = %d, want 6", row.PhysicalAddressLength)
	}
	if row.State != nlnsPermanent {
		t.Fatalf("State = %d, want %d", row.State, nlnsPermanent)
	}
}

func TestLookupLiveGatewayNeighbor(t *testing.T) {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		t.Skipf("no active outbound interface: %v", err)
	}
	localIP := conn.LocalAddr().(*net.UDPAddr).IP.To4()
	conn.Close()

	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("net.Interfaces failed: %v", err)
	}
	var ifaceIdx uint32
	for _, ifi := range ifaces {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && ipn.IP.To4().Equal(localIP) {
				ifaceIdx = uint32(ifi.Index)
			}
		}
	}
	if ifaceIdx == 0 {
		t.Skip("could not match active interface index")
	}

	gwIP := defaultGatewayIP(Device{IP: localIP})
	mac, ok := lookupNeighborMAC(ifaceIdx, gwIP)
	if !ok {
		t.Skipf("gateway %s not currently in neighbor cache on ifIdx %d", gwIP, ifaceIdx)
	}
	t.Logf("GetIpNetEntry2 resolved gateway %s -> %s on ifIdx %d", gwIP, mac, ifaceIdx)
}

func TestPinNeighborGuards(t *testing.T) {
	activeIfaceMu.Lock()
	prevIdx := activeIfaceIdx
	prevMAC := activeHostMAC
	activeIfaceIdx = 99999
	activeHostMAC = net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	activeIfaceMu.Unlock()
	defer func() {
		activeIfaceMu.Lock()
		activeIfaceIdx = prevIdx
		activeHostMAC = prevMAC
		activeIfaceMu.Unlock()
	}()

	// Should silently ignore host MAC, zero MAC, and invalid IP without touching the map.
	pinNeighbor(net.ParseIP("192.168.1.1"), net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	pinNeighbor(net.ParseIP("192.168.1.1"), net.HardwareAddr{0, 0, 0, 0, 0, 0})
	pinNeighbor(net.IPv4zero, net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66})

	pinnedNeighborsMu.Lock()
	n := len(pinnedNeighbors)
	pinnedNeighborsMu.Unlock()
	if n != 0 {
		t.Fatalf("expected 0 pinned neighbors after guarded calls, got %d", n)
	}
}

func makeTestIPv4Packet(src, dst string, totalLen int) []byte {
	if totalLen < 20 {
		totalLen = 20
	}
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	pkt[2] = byte(totalLen >> 8)
	pkt[3] = byte(totalLen)
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	return pkt
}

func TestAccountHostPacket(t *testing.T) {
	hostMAC := net.HardwareAddr{0xc4, 0x65, 0x16, 0x9c, 0xa1, 0x4b}
	hostIP := net.ParseIP("192.168.1.73").To4()
	hostKey := createDeviceHash("", hostMAC.String())
	hostDev := &Device{IP: hostIP, MAC: hostMAC}
	otherDev := &Device{IP: net.ParseIP("192.168.1.141").To4()}

	devices := &Devices{
		Devices: DeviceMap{
			hostKey: hostDev,
			"other": otherDev,
		},
		TotalSent:     new(int64),
		TotalRecieved: new(int64),
		mu:            &sync.RWMutex{},
	}

	now := time.Now()
	// Outbound from host
	accountHostPacket(devices, hostKey, hostIP, makeTestIPv4Packet("192.168.1.73", "8.8.8.8", 120), now)
	// Inbound to host
	accountHostPacket(devices, hostKey, hostIP, makeTestIPv4Packet("8.8.8.8", "192.168.1.73", 480), now)
	// Unrelated traffic (ignored)
	accountHostPacket(devices, hostKey, hostIP, makeTestIPv4Packet("192.168.1.141", "8.8.8.8", 900), now)

	if hostDev.BytesSent != 120 {
		t.Fatalf("host BytesSent = %d, want 120", hostDev.BytesSent)
	}
	if hostDev.BytesReceived != 480 {
		t.Fatalf("host BytesReceived = %d, want 480", hostDev.BytesReceived)
	}
	if otherDev.BytesSent != 0 || otherDev.BytesReceived != 0 {
		t.Fatalf("other device should not be touched by accountHostPacket: sent=%d recv=%d", otherDev.BytesSent, otherDev.BytesReceived)
	}

	wantFilter := "ip and !loopback and (ip.SrcAddr == 192.168.1.73 or ip.DstAddr == 192.168.1.73)"
	if got := hostSniffFilter(hostIP); got != wantFilter {
		t.Fatalf("hostSniffFilter = %q, want %q", got, wantFilter)
	}
}
