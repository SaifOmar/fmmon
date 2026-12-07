package engine

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type limitKey struct {
	ip  [4]byte
	dir string
}

type tokenBucket struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func (b *tokenBucket) refill(now time.Time) {
	if now.After(b.last) {
		b.tokens += now.Sub(b.last).Seconds() * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
}

func (b *tokenBucket) canTake(need float64) bool {
	if b.tokens >= need {
		return true
	}
	return need > b.burst && b.tokens >= b.burst
}

type trafficShaper struct {
	mu      sync.Mutex
	buckets map[limitKey]*tokenBucket
}

func newTrafficShaper() *trafficShaper {
	return &trafficShaper{
		buckets: make(map[limitKey]*tokenBucket),
	}
}

func parseRateKbit(rate string) (float64, error) {
	s := strings.TrimSpace(strings.ToLower(rate))
	s = strings.TrimSuffix(s, "kbit")
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid rate %q", rate)
	}
	return v * 1000 / 8, nil
}

func parseIPv4Key(ip string) ([4]byte, error) {
	var key [4]byte
	parsed := net.ParseIP(strings.TrimSpace(ip)).To4()
	if parsed == nil {
		return key, fmt.Errorf("invalid ipv4 address %q", ip)
	}
	copy(key[:], parsed)
	return key, nil
}

func (s *trafficShaper) set(ip, dir, rate string) error {
	if dir != "up" && dir != "down" {
		return fmt.Errorf("invalid rate type %q", dir)
	}
	key, err := parseIPv4Key(ip)
	if err != nil {
		return err
	}
	bps, err := parseRateKbit(rate)
	if err != nil {
		return err
	}
	burst := bps * 0.25
	if burst < 4500 {
		burst = 4500
	}
	if burst > 256*1024 {
		burst = 256 * 1024
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buckets == nil {
		s.buckets = make(map[limitKey]*tokenBucket)
	}
	lk := limitKey{ip: key, dir: dir}
	tokens := burst
	if existing, ok := s.buckets[lk]; ok {
		existing.refill(now)
		if existing.tokens < tokens {
			tokens = existing.tokens
		}
	}
	s.buckets[lk] = &tokenBucket{
		rate:   bps,
		burst:  burst,
		tokens: tokens,
		last:   now,
	}
	return nil
}

func (s *trafficShaper) remove(ip, dir string) error {
	if dir != "up" && dir != "down" {
		return fmt.Errorf("invalid rate type %q", dir)
	}
	key, err := parseIPv4Key(ip)
	if err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.buckets, limitKey{ip: key, dir: dir})
	s.mu.Unlock()
	return nil
}

func (s *trafficShaper) clear() {
	s.mu.Lock()
	s.buckets = make(map[limitKey]*tokenBucket)
	s.mu.Unlock()
}

func (s *trafficShaper) allowForward(src, dst [4]byte, size int, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buckets) == 0 {
		return true
	}
	up := s.buckets[limitKey{ip: src, dir: "up"}]
	down := s.buckets[limitKey{ip: dst, dir: "down"}]
	if up == nil && down == nil {
		return true
	}
	need := float64(size)
	if up != nil {
		up.refill(now)
		if !up.canTake(need) {
			return false
		}
	}
	if down != nil {
		down.refill(now)
		if !down.canTake(need) {
			return false
		}
	}
	if up != nil {
		up.tokens -= need
	}
	if down != nil {
		down.tokens -= need
	}
	return true
}

func parseIPv4Packet(pkt []byte) (src, dst [4]byte, totalLen int, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return src, dst, 0, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		return src, dst, 0, false
	}
	totalLen = int(pkt[2])<<8 | int(pkt[3])
	if totalLen < ihl || totalLen > len(pkt) {
		totalLen = len(pkt)
	}
	copy(src[:], pkt[12:16])
	copy(dst[:], pkt[16:20])
	return src, dst, totalLen, true
}

func bytesEqual4(ip net.IP, b [4]byte) bool {
	return len(ip) == 4 && ip[0] == b[0] && ip[1] == b[1] && ip[2] == b[2] && ip[3] == b[3]
}

func processForwardPacket(devices *Devices, s *trafficShaper, hostIP net.IP, pkt []byte, now time.Time) bool {
	srcIP, dstIP, ipLen, ok := parseIPv4Packet(pkt)
	if !ok {
		return true
	}
	if host4 := hostIP.To4(); host4 != nil {
		if bytesEqual4(host4, srcIP) || bytesEqual4(host4, dstIP) {
			return true
		}
	}

	var srcDev, dstDev *Device
	devices.mu.Lock()
	for _, d := range devices.Devices {
		ip4 := d.IP.To4()
		if ip4 == nil {
			continue
		}
		if bytesEqual4(ip4, srcIP) {
			srcDev = d
		}
		if bytesEqual4(ip4, dstIP) {
			dstDev = d
		}
	}
	if (srcDev != nil && srcDev.Blocked) || (dstDev != nil && dstDev.Blocked) {
		devices.mu.Unlock()
		return false
	}
	if s != nil && !s.allowForward(srcIP, dstIP, ipLen, now) {
		devices.mu.Unlock()
		return false
	}
	nBytes := int64(ipLen)
	if srcDev != nil {
		srcDev.BytesSent += nBytes
		srcDev.lastSeen = now
		srcDev.Reachable = true
	}
	if dstDev != nil {
		dstDev.BytesReceived += nBytes
		dstDev.lastSeen = now
		dstDev.Reachable = true
	}
	devices.mu.Unlock()
	return true
}
