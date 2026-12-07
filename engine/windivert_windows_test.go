//go:build windows

package engine

import (
	"net"
	"os"
	"sync"
	"testing"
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
