package engine

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

func makeIPv4Packet(src, dst string, totalLen int) []byte {
	if totalLen < 20 {
		totalLen = 20
	}
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	return pkt
}

func TestParseRateKbit(t *testing.T) {
	bps, err := parseRateKbit("800kbit")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if bps != 100000 {
		t.Fatalf("got %v, want 100000", bps)
	}

	bps, err = parseRateKbit("8kbit")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if bps != 1000 {
		t.Fatalf("got %v, want 1000", bps)
	}

	for _, bad := range []string{"", "0kbit", "-10kbit", "abc"} {
		if _, err := parseRateKbit(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestParseIPv4Packet(t *testing.T) {
	pkt := makeIPv4Packet("192.168.1.50", "8.8.8.8", 1200)
	src, dst, n, ok := parseIPv4Packet(pkt)
	if !ok {
		t.Fatal("expected valid ipv4 packet")
	}
	if net.IP(src[:]).String() != "192.168.1.50" || net.IP(dst[:]).String() != "8.8.8.8" || n != 1200 {
		t.Fatalf("unexpected parse result: src=%v dst=%v len=%d", src, dst, n)
	}

	if _, _, _, ok := parseIPv4Packet([]byte{0x60, 0, 0, 0}); ok {
		t.Fatal("expected ipv6/short packet to fail parse")
	}
}

func TestTrafficShaperLimitsAndRefills(t *testing.T) {
	s := newTrafficShaper()
	if err := s.set("192.168.1.50", "down", "800kbit"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	src, _ := parseIPv4Key("8.8.8.8")
	dst, _ := parseIPv4Key("192.168.1.50")

	base := time.Now().Add(time.Second)
	allowedBytes := 0
	for i := 0; i < 40; i++ {
		if s.allowForward(src, dst, 1500, base) {
			allowedBytes += 1500
		}
	}
	if allowedBytes == 0 || allowedBytes > 25000 {
		t.Fatalf("initial burst out of expected range: %d", allowedBytes)
	}

	allowedAfter := 0
	for step := 1; step <= 20; step++ {
		now := base.Add(time.Duration(step) * 100 * time.Millisecond)
		for i := 0; i < 20; i++ {
			if s.allowForward(src, dst, 1500, now) {
				allowedAfter += 1500
			}
		}
	}
	if allowedAfter < 180000 || allowedAfter > 210000 {
		t.Fatalf("2s sustained bytes = %d, expected ~200000", allowedAfter)
	}

	if !s.allowForward(dst, src, 1500, base) {
		t.Fatal("upload direction should not be limited when only down limit is set")
	}

	if err := s.remove("192.168.1.50", "down"); err != nil {
		t.Fatalf("remove failed: %v", err)
	}
	for i := 0; i < 50; i++ {
		if !s.allowForward(src, dst, 1500, base) {
			t.Fatal("expected unlimited traffic after remove")
		}
	}
}

func TestTrafficShaperOversizedPacketDoesNotStarve(t *testing.T) {
	s := newTrafficShaper()
	if err := s.set("192.168.1.60", "down", "80kbit"); err != nil {
		t.Fatalf("set failed: %v", err)
	}
	src, _ := parseIPv4Key("1.1.1.1")
	dst, _ := parseIPv4Key("192.168.1.60")
	base := time.Now().Add(time.Second)

	if !s.allowForward(src, dst, 9000, base) {
		t.Fatal("expected oversized packet to pass when bucket is full")
	}
	if s.allowForward(src, dst, 1500, base) {
		t.Fatal("expected immediate follow-up packet to be throttled during deficit")
	}
	if !s.allowForward(src, dst, 1500, base.Add(2*time.Second)) {
		t.Fatal("expected bucket to recover after refill")
	}
}

func TestTrafficShaperConcurrentAccess(t *testing.T) {
	s := newTrafficShaper()
	src, _ := parseIPv4Key("192.168.1.20")
	dst, _ := parseIPv4Key("8.8.8.8")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = s.set("192.168.1.20", "up", "400kbit")
			_ = s.remove("192.168.1.20", "up")
		}
	}()
	go func() {
		defer wg.Done()
		now := time.Now()
		for i := 0; i < 400; i++ {
			s.allowForward(src, dst, 1000, now.Add(time.Duration(i)*time.Millisecond))
		}
	}()
	wg.Wait()
}

func TestProcessForwardPacketBlockingShapingAndAccounting(t *testing.T) {
	victimMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	victim := &Device{
		IP:  net.ParseIP("192.168.1.50").To4(),
		MAC: victimMAC,
	}
	ds := &Devices{
		Devices: DeviceMap{
			createDeviceHash("", victimMAC.String()): victim,
		},
		TotalSent:     new(int64),
		TotalRecieved: new(int64),
		mu:            &sync.RWMutex{},
	}
	hostIP := net.ParseIP("192.168.1.10").To4()
	shaper := newTrafficShaper()
	now := time.Now()

	upPkt := makeIPv4Packet("192.168.1.50", "8.8.8.8", 1000)
	downPkt := makeIPv4Packet("8.8.8.8", "192.168.1.50", 1400)
	hostPkt := makeIPv4Packet("192.168.1.10", "8.8.8.8", 800)

	if !processForwardPacket(ds, shaper, hostIP, upPkt, now) {
		t.Fatal("expected unblocked upload to pass")
	}
	if !processForwardPacket(ds, shaper, hostIP, downPkt, now) {
		t.Fatal("expected unblocked download to pass")
	}
	if victim.BytesSent != 1000 || victim.BytesReceived != 1400 || !victim.Reachable {
		t.Fatalf("unexpected accounting: sent=%d recv=%d reachable=%v", victim.BytesSent, victim.BytesReceived, victim.Reachable)
	}

	victim.Blocked = true
	if processForwardPacket(ds, shaper, hostIP, upPkt, now) {
		t.Fatal("expected blocked upload to be dropped")
	}
	if processForwardPacket(ds, shaper, hostIP, downPkt, now) {
		t.Fatal("expected blocked download to be dropped")
	}
	if victim.BytesSent != 1000 || victim.BytesReceived != 1400 {
		t.Fatalf("blocked packets should not increment counters: sent=%d recv=%d", victim.BytesSent, victim.BytesReceived)
	}

	if !processForwardPacket(ds, shaper, hostIP, hostPkt, now) {
		t.Fatal("expected host packet to pass")
	}

	victim.Blocked = false
	if err := shaper.set("192.168.1.50", "down", "80kbit"); err != nil {
		t.Fatalf("set failed: %v", err)
	}
	passed := 0
	for i := 0; i < 20; i++ {
		if processForwardPacket(ds, shaper, hostIP, downPkt, now) {
			passed++
		}
	}
	if passed == 0 || passed >= 20 {
		t.Fatalf("expected rate limiter to pass burst and drop excess, passed=%d/20", passed)
	}
}
