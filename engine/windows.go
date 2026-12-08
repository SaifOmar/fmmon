//go:build windows

package engine

import (
	"bytes"
	"context"
	"encoding/binary"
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

const (
	nlnsPermanent           uint32 = 6
	errObjectAlreadyExists  uint32 = 5010
	errNotFound             uint32 = 1168
	maxPhysAddrLen                 = 32
)

// mibIpNetRow2 mirrors Windows' MIB_IPNET_ROW2 (netioapi.h) on 64-bit Windows.
type mibIpNetRow2 struct {
	Address               [28]byte
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [maxPhysAddrLen]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint8
	_                     [3]byte
	ReachabilityTime      uint32
}

var (
	dllHandle            *windows.LazyDLL
	winShaper            = newTrafficShaper()
	activeIfaceMu        sync.RWMutex
	activeIface          string
	activeIfaceIdx       uint32
	activeHostMAC        net.HardwareAddr
	activeForwardChanged bool

	pinnedNeighborsMu sync.Mutex
	pinnedNeighbors   = make(map[[4]byte][6]byte)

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

	var ifaceIdx uint32
	if ifi, err := net.InterfaceByName(host.IfaceFriendly); err == nil {
		ifaceIdx = uint32(ifi.Index)
	}
	hostMACCopy := make(net.HardwareAddr, len(host.MAC))
	copy(hostMACCopy, host.MAC)

	activeIfaceMu.Lock()
	activeIface = host.IfaceFriendly
	activeIfaceIdx = ifaceIdx
	activeHostMAC = hostMACCopy
	activeIfaceMu.Unlock()

	if gwIP := defaultGatewayIP(host); gwIP != nil {
		if mac, ok := lookupNeighborMAC(ifaceIdx, gwIP); ok {
			pinNeighbor(gwIP, mac)
		}
	}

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

	hostSniffDone := make(chan struct{})
	go sniffHostTraffic(devices, host, ctx, loopDone, hostSniffDone)

	defer func() {
		close(loopDone)
		<-watchDone
		<-tickDone
		<-hostSniffDone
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

	unpinAllNeighbors()

	if changed && iface != "" {
		_ = SetNetworkForwardState([]string{e.Host.Interface, iface}, FORWARD_DROP)
	}
}

func makeIpNetRow2(ifaceIdx uint32, ip4 net.IP, mac net.HardwareAddr) mibIpNetRow2 {
	var row mibIpNetRow2
	binary.LittleEndian.PutUint16(row.Address[0:2], windows.AF_INET)
	copy(row.Address[4:8], ip4)
	row.InterfaceIndex = ifaceIdx
	if len(mac) > 0 {
		n := copy(row.PhysicalAddress[:], mac)
		row.PhysicalAddressLength = uint32(n)
	}
	row.State = nlnsPermanent
	return row
}

func getIpNetEntry2(row *mibIpNetRow2) uint32 {
	loadDll()
	proc := dllHandle.NewProc("GetIpNetEntry2")
	ret, _, _ := proc.Call(uintptr(unsafe.Pointer(row)))
	return uint32(ret)
}

func createIpNetEntry2(row *mibIpNetRow2) uint32 {
	loadDll()
	proc := dllHandle.NewProc("CreateIpNetEntry2")
	ret, _, _ := proc.Call(uintptr(unsafe.Pointer(row)))
	return uint32(ret)
}

func deleteIpNetEntry2(row *mibIpNetRow2) uint32 {
	loadDll()
	proc := dllHandle.NewProc("DeleteIpNetEntry2")
	ret, _, _ := proc.Call(uintptr(unsafe.Pointer(row)))
	return uint32(ret)
}

func lookupNeighborMAC(ifaceIdx uint32, ip net.IP) (net.HardwareAddr, bool) {
	ip4 := ip.To4()
	if ifaceIdx == 0 || ip4 == nil || ip4.IsUnspecified() {
		return nil, false
	}
	row := makeIpNetRow2(ifaceIdx, ip4, nil)
	if ret := getIpNetEntry2(&row); ret != 0 {
		return nil, false
	}
	if row.PhysicalAddressLength != 6 {
		return nil, false
	}
	mac := make(net.HardwareAddr, 6)
	copy(mac, row.PhysicalAddress[:6])
	if bytes.Equal(mac, []byte{0, 0, 0, 0, 0, 0}) {
		return nil, false
	}
	return mac, true
}

// pinNeighbor pins a permanent (active-store) ARP neighbor entry on Windows so
// our own outgoing spoofed ARP replies via Npcap cannot self-poison Windows'
// local neighbor cache.
func pinNeighbor(ip net.IP, mac net.HardwareAddr) {
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsUnspecified() || len(mac) != 6 {
		return
	}
	if bytes.Equal(mac, []byte{0, 0, 0, 0, 0, 0}) {
		return
	}

	activeIfaceMu.RLock()
	ifaceIdx := activeIfaceIdx
	hostMAC := activeHostMAC
	activeIfaceMu.RUnlock()
	if ifaceIdx == 0 || (len(hostMAC) == 6 && bytes.Equal(mac, hostMAC)) {
		return
	}

	var ipKey [4]byte
	var macVal [6]byte
	copy(ipKey[:], ip4)
	copy(macVal[:], mac)

	pinnedNeighborsMu.Lock()
	defer pinnedNeighborsMu.Unlock()

	if prev, ok := pinnedNeighbors[ipKey]; ok && prev == macVal {
		return
	}

	// Preserve pre-existing permanent entries that the user configured manually.
	if _, alreadyOurs := pinnedNeighbors[ipKey]; !alreadyOurs {
		existing := makeIpNetRow2(ifaceIdx, ip4, nil)
		if getIpNetEntry2(&existing) == 0 &&
			existing.State == nlnsPermanent &&
			existing.PhysicalAddressLength == 6 &&
			bytes.Equal(existing.PhysicalAddress[:6], mac) {
			return
		}
	}

	row := makeIpNetRow2(ifaceIdx, ip4, mac)
	_ = deleteIpNetEntry2(&row)
	ret := createIpNetEntry2(&row)
	if ret == errObjectAlreadyExists {
		_ = deleteIpNetEntry2(&row)
		ret = createIpNetEntry2(&row)
	}
	if ret != 0 {
		log.Printf("pinNeighbor(%s -> %s, ifIdx=%d) failed with code %d", ip4.String(), mac.String(), ifaceIdx, ret)
		return
	}
	pinnedNeighbors[ipKey] = macVal
}

func unpinNeighbor(ip net.IP) {
	ip4 := ip.To4()
	if ip4 == nil {
		return
	}
	var ipKey [4]byte
	copy(ipKey[:], ip4)

	activeIfaceMu.RLock()
	ifaceIdx := activeIfaceIdx
	activeIfaceMu.RUnlock()

	pinnedNeighborsMu.Lock()
	defer pinnedNeighborsMu.Unlock()

	if _, ok := pinnedNeighbors[ipKey]; !ok {
		return
	}
	delete(pinnedNeighbors, ipKey)
	if ifaceIdx == 0 {
		return
	}
	row := makeIpNetRow2(ifaceIdx, ip4, nil)
	if ret := deleteIpNetEntry2(&row); ret != 0 && ret != errNotFound {
		log.Printf("unpinNeighbor(%s, ifIdx=%d) failed with code %d", ip4.String(), ifaceIdx, ret)
	}
}

func unpinAllNeighbors() {
	activeIfaceMu.RLock()
	ifaceIdx := activeIfaceIdx
	activeIfaceMu.RUnlock()

	pinnedNeighborsMu.Lock()
	entries := make([][4]byte, 0, len(pinnedNeighbors))
	for ipKey := range pinnedNeighbors {
		entries = append(entries, ipKey)
	}
	pinnedNeighbors = make(map[[4]byte][6]byte)
	pinnedNeighborsMu.Unlock()

	if ifaceIdx == 0 {
		return
	}
	for _, ipKey := range entries {
		row := makeIpNetRow2(ifaceIdx, net.IP(ipKey[:]), nil)
		if ret := deleteIpNetEntry2(&row); ret != 0 && ret != errNotFound {
			log.Printf("unpinNeighbor(%s, ifIdx=%d) failed with code %d", net.IP(ipKey[:]).String(), ifaceIdx, ret)
		}
	}
}

func hostSniffFilter(hostIP net.IP) string {
	ip4 := hostIP.To4()
	if ip4 == nil {
		return "ip and !loopback"
	}
	return fmt.Sprintf("ip and !loopback and (ip.SrcAddr == %s or ip.DstAddr == %s)", ip4.String(), ip4.String())
}

func accountHostPacket(devices *Devices, hostKey string, hostIP net.IP, pkt []byte, now time.Time) {
	host4 := hostIP.To4()
	if host4 == nil || devices == nil || devices.mu == nil {
		return
	}
	srcIP, dstIP, ipLen, ok := parseIPv4Packet(pkt)
	if !ok {
		return
	}
	isSent := bytesEqual4(host4, srcIP)
	isRecv := bytesEqual4(host4, dstIP)
	if !isSent && !isRecv {
		return
	}

	nBytes := int64(ipLen)
	devices.mu.Lock()
	hostDev := devices.Devices[hostKey]
	if hostDev == nil {
		for _, d := range devices.Devices {
			if d.IP.Equal(host4) {
				hostDev = d
				break
			}
		}
	}
	if hostDev != nil {
		if isSent {
			hostDev.BytesSent += nBytes
		}
		if isRecv {
			hostDev.BytesReceived += nBytes
		}
		hostDev.lastSeen = now
		hostDev.Reachable = true
	}
	devices.mu.Unlock()
}

// sniffHostTraffic passively counts local IPv4 traffic for the host machine on
// WINDIVERT_LAYER_NETWORK (since WINDIVERT_LAYER_NETWORK_FORWARD only sees
// transit packets forwarded for other devices). Because SNIFF|RECV_ONLY never
// diverts packets, it cannot drop or delay local host connectivity.
func sniffHostTraffic(devices *Devices, host Device, ctx context.Context, loopDone, done chan struct{}) {
	defer close(done)

	host4 := host.IP.To4()
	if host4 == nil || len(host.MAC) == 0 {
		return
	}
	filter := hostSniffFilter(host4)
	wd, err := openWinDivert(filter, winDivertLayerNetwork, 0, winDivertFlagSniff|winDivertFlagRecvOnly)
	if err != nil {
		log.Println("hostSniff: WinDivertOpen failed:", err)
		return
	}
	_ = wd.setParam(winDivertParamQueueLength, winDivertQueueLengthMax)
	_ = wd.setParam(winDivertParamQueueSize, winDivertQueueSizeMax)

	sniffStop := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = wd.shutdown(winDivertShutdownBoth)
		case <-loopDone:
			_ = wd.shutdown(winDivertShutdownBoth)
		case <-sniffStop:
		}
	}()

	defer func() {
		close(sniffStop)
		<-watchDone
		_ = wd.close()
	}()

	hostKey := createDeviceHash("", net.HardwareAddr(host.MAC).String())
	buf := make([]byte, winDivertBufSize)
	var addr winDivertAddress
	for {
		n, err := wd.recv(buf, &addr)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_INVALID_HANDLE) {
				return
			}
			select {
			case <-loopDone:
				return
			default:
			}
			log.Println("hostSniff: WinDivertRecv error:", err)
			continue
		}
		accountHostPacket(devices, hostKey, host4, buf[:n], time.Now())
	}
}
