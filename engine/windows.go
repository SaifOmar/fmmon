//go:build windows

package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"sync"
	"time"
	"unsafe"

	"github.com/gopacket/gopacket/pcap"
	"golang.org/x/sys/windows"
)

var (
	dllHandle            *windows.LazyDLL
	winShaper            = newTrafficShaper()
	activeIfaceMu        sync.RWMutex
	activeIface          string
	activeForwardChanged bool

	relayMu   sync.Mutex
	relayWD   *winDivertHandle
	relayDone chan struct{}
)

func cleanDeviceForwardBlock(d *Device) error {
	return nil
}

func setup_platform(ifaces []string, host Device) error {
	if len(host.Mask.Mask) != net.IPv4len {
		return errors.New("Npcap could not find the active network interface; verify Npcap is installed and run as Administrator")
	}

	activeIfaceMu.Lock()
	activeIface = host.IfaceFriendly
	activeIfaceMu.Unlock()

	changed := false
	state := GetNetworkForwardState(ifaces)
	log.Println("state", state)
	if state != FORWARD_ACCEPT {
		if err := SetNetworkForwardState(ifaces, FORWARD_ACCEPT); err != nil {
			return err
		}
		if GetNetworkForwardState(ifaces) != FORWARD_ACCEPT {
			return fmt.Errorf("couldn't enable forwarding state :(%s) for dev (%s)", state, host.Interface)
		}
		changed = true
		activeIfaceMu.Lock()
		activeForwardChanged = true
		activeIfaceMu.Unlock()
	}

	wd, err := openWinDivert("ip", winDivertLayerNetworkForward, 0, 0)
	if err != nil {
		if changed {
			_ = SetNetworkForwardState(ifaces, FORWARD_DROP)
			activeIfaceMu.Lock()
			activeForwardChanged = false
			activeIfaceMu.Unlock()
		}
		return err
	}
	_ = wd.setParam(winDivertParamQueueLength, winDivertQueueLengthMax)
	_ = wd.setParam(winDivertParamQueueSize, winDivertQueueSizeMax)

	relayMu.Lock()
	prev := relayWD
	relayWD = wd
	relayMu.Unlock()
	if prev != nil {
		_ = prev.shutdown(winDivertShutdownBoth)
		_ = prev.close()
	}

	TeardownLimiter(host.Interface)
	return InitLimiter(host.Interface)
}

func EnsureNetRawCap() (bool, string) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		if exe, err := os.Executable(); err == nil {
			verb, _ := windows.UTF16PtrFromString("runas")
			exePtr, _ := windows.UTF16PtrFromString(exe)
			argsPtr, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine(os.Args[1:]))
			cwd, _ := os.Getwd()
			cwdPtr, _ := windows.UTF16PtrFromString(cwd)
			if err := windows.ShellExecute(0, verb, exePtr, argsPtr, cwdPtr, windows.SW_SHOWNORMAL); err == nil {
				os.Exit(0)
			}
		}
		return false, "Administrator privileges are required. Right-click fmmon.exe and choose 'Run as administrator'."
	}

	if err := pcap.LoadWinPCAP(); err != nil {
		return false, "Npcap is not installed. Download and install Npcap from https://npcap.com and restart fmmon."
	}

	if err := checkWinDivert(); err != nil {
		return false, err.Error()
	}

	return true, ""
}

func setDeviceForwardBlock(d *Device, block bool) error {
	d.Blocked = block
	return nil
}

func TeardownLimiter(iface string) {
	winShaper.clear()
}

func InitLimiter(iface string) error {
	winShaper.clear()
	return nil
}

func addRateLimit(iface, victimIP, rateType, rate string) error {
	return winShaper.set(victimIP, rateType, rate)
}

func removeRateLimit(iface, victimIP, rateType string) error {
	return winShaper.remove(victimIP, rateType)
}

func loadDll() {
	if dllHandle == nil {
		dllHandle = windows.NewLazySystemDLL("iphlpapi.dll")
	}
}

func getMaxFrameLen() int {
	return math.MaxInt
}

func GetIpFwdState() bool {
	activeIfaceMu.RLock()
	iface := activeIface
	activeIfaceMu.RUnlock()
	if iface == "" {
		return false
	}
	return GetNetworkForwardState([]string{"", iface}) == FORWARD_ACCEPT
}

func SetNetworkForwardState(iface []string, state forwardState) error {
	loadDll()
	row, err := getIfaceRow(iface)
	if err != nil {
		return err
	}
	row.SitePrefixLength = 0
	if state == FORWARD_ACCEPT {
		if row.ForwardingEnabled == 0 {
			row.ForwardingEnabled = 1
		}
	} else if state == FORWARD_DROP {
		if row.ForwardingEnabled == 1 {
			row.ForwardingEnabled = 0
		}
	} else {
		return nil
	}

	log.Printf("ForwardingEnabled: %d", row.ForwardingEnabled)
	setIpInterfaceEntry := dllHandle.NewProc("SetIpInterfaceEntry")
	ret, _, _ := setIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if ret != 0 {
		return fmt.Errorf("SetIpInterfaceEntry failed with code: %d", ret)
	}
	return nil
}

func getIfaceRow(iface []string) (windows.MibIpInterfaceRow, error) {
	if len(iface) < 2 || iface[1] == "" {
		return windows.MibIpInterfaceRow{}, errors.New("empty interface name")
	}
	ifi, err := net.InterfaceByName(iface[1])
	if err != nil {
		return windows.MibIpInterfaceRow{}, err
	}

	row := windows.MibIpInterfaceRow{
		Family:         windows.AF_INET,
		InterfaceIndex: uint32(ifi.Index),
	}

	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return windows.MibIpInterfaceRow{}, fmt.Errorf("GetIpInterfaceEntry failed for %q (index %d): %w", iface[1], ifi.Index, err)
	}
	return row, nil
}

func GetNetworkForwardState(iface []string) forwardState {
	row, err := getIfaceRow(iface)
	if err != nil {
		return FORWARD_DROP
	}
	if row.ForwardingEnabled != 0 {
		return FORWARD_ACCEPT
	}
	return FORWARD_DROP
}

func defaultGatewayIP(host Device) net.IP {
	size := uint32(15000)
	for range 3 {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, aa, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			break
		}
		host4 := host.IP.To4()
		for cur := aa; cur != nil; cur = cur.Next {
			matched := false
			for ua := cur.FirstUnicastAddress; ua != nil; ua = ua.Next {
				if ip := ua.Address.IP().To4(); ip != nil && host4 != nil && ip.Equal(host4) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			for gw := cur.FirstGatewayAddress; gw != nil; gw = gw.Next {
				if ip := gw.Address.IP().To4(); ip != nil && !ip.IsUnspecified() {
					out := make(net.IP, net.IPv4len)
					copy(out, ip)
					return out
				}
			}
		}
		break
	}
	return net.ParseIP("192.168.1.1")
}

func relay(devices *Devices, host Device, ctx context.Context, errChan chan error) {
	relayMu.Lock()
	wd := relayWD
	relayMu.Unlock()

	if wd == nil {
		var err error
		wd, err = openWinDivert("ip", winDivertLayerNetworkForward, 0, 0)
		if err != nil {
			log.Println("relay: WinDivertOpen failed:", err)
			select {
			case errChan <- err:
			case <-ctx.Done():
			}
			return
		}
		_ = wd.setParam(winDivertParamQueueLength, winDivertQueueLengthMax)
		_ = wd.setParam(winDivertParamQueueSize, winDivertQueueSizeMax)
	}

	done := make(chan struct{})
	loopDone := make(chan struct{})
	watchDone := make(chan struct{})

	relayMu.Lock()
	relayWD = wd
	relayDone = done
	relayMu.Unlock()

	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = wd.shutdown(winDivertShutdownBoth)
		case <-loopDone:
		}
	}()

	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-loopDone:
				return
			case <-ticker.C:
				devices.mu.Lock()
				for _, d := range devices.Devices {
					devices.TotalSent, devices.TotalRecieved = d.tick(devices.TotalSent, devices.TotalRecieved)
				}
				devices.mu.Unlock()
			}
		}
	}()

	defer func() {
		close(loopDone)
		<-watchDone
		<-tickDone
		relayMu.Lock()
		if relayWD == wd {
			relayWD = nil
			relayDone = nil
		}
		relayMu.Unlock()
		_ = wd.close()
		close(done)
	}()

	buf := make([]byte, winDivertBufSize)
	var addr winDivertAddress
	for {
		n, err := wd.recv(buf, &addr)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, windows.ERROR_NO_DATA) {
				return
			}
			log.Println("relay: WinDivertRecv error:", err)
			if errors.Is(err, windows.ERROR_INVALID_HANDLE) {
				return
			}
			continue
		}
		pkt := buf[:n]
		if !processForwardPacket(devices, winShaper, host.IP, pkt, time.Now()) {
			continue
		}
		if _, err := wd.send(pkt, &addr); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Println("relay: WinDivertSend error:", err)
		}
	}
}

func shutdown(e *Engine) {
	relayMu.Lock()
	wd := relayWD
	done := relayDone
	relayMu.Unlock()

	if wd != nil {
		_ = wd.shutdown(winDivertShutdownBoth)
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	} else if wd != nil {
		_ = wd.close()
		relayMu.Lock()
		if relayWD == wd {
			relayWD = nil
		}
		relayMu.Unlock()
	}

	TeardownLimiter(e.Host.Interface)

	activeIfaceMu.Lock()
	changed := activeForwardChanged
	iface := activeIface
	activeForwardChanged = false
	activeIfaceMu.Unlock()

	if changed && iface != "" {
		_ = SetNetworkForwardState([]string{e.Host.Interface, iface}, FORWARD_DROP)
	}
}
