package viewmodel

import (
	"bytes"
	"net"
	"sort"

	"github.com/saif/spoofer/engine"
)

type Device struct {
	Name        string
	IP          string
	MAC         string
	Vendor      string
	Role        string
	Reachable   bool
	UpRate      string
	DownRate    string
	UpLimit     string
	DownLimit   string
	UpLimitKB   float64
	DownLimitKB float64
	TotalUp     string
	TotalDown   string
	State       []string
	Blocked     bool
}

type Day struct {
	Sent     string
	Received string
	Devices  []Device
}

func DevicesFromSnapshot(found []engine.Device, hostIP net.IP, gwIP net.IP, gwFound bool) []Device {
	out := make([]Device, 0, len(found))
	for _, d := range found {
		state := []string{"reachable"}
		blocked := d.Blocked
		if blocked {
			state = []string{"blocked"}
		} else if !d.Reachable {
			state = []string{"unreachable"}
		}

		role := ""
		switch {
		case hostIP != nil && d.IP.Equal(hostIP):
			role = "host"
		case gwFound && d.IP.Equal(gwIP):
			role = "gateway"
		}

		mac := ""
		if d.MAC != nil {
			mac = net.HardwareAddr(d.MAC).String()
		}

		out = append(out, Device{
			Name:        d.Name,
			IP:          d.IP.String(),
			MAC:         mac,
			Vendor:      d.Vendor,
			Role:        role,
			Reachable:   d.Reachable,
			UpRate:      FormatRate(d.UpRate),
			DownRate:    FormatRate(d.DownRate),
			UpLimit:     FormatLimit(d.UpRateLimit),
			DownLimit:   FormatLimit(d.DownRateLimit),
			UpLimitKB:   KbitToKB(d.UpRateLimit),
			DownLimitKB: KbitToKB(d.DownRateLimit),
			TotalUp:     FormatBytes(d.BytesSent),
			TotalDown:   FormatBytes(d.BytesReceived),
			State:       state,
			Blocked:     blocked,
		})
	}

	sortDevices(out)
	return out
}

func DayFromSnapshot(snap engine.DaySnapshot, ok bool) Day {
	if !ok {
		return Day{}
	}
	view := Day{
		Sent:     FormatBytes(snap.TotalUp),
		Received: FormatBytes(snap.TotalDown),
	}
	for _, d := range snap.Devices {
		state := []string{"reachable"}
		if d.Blocked {
			state = []string{"blocked"}
		} else if !d.Reachable {
			state = []string{"unreachable"}
		}
		view.Devices = append(view.Devices, Device{
			Name:        d.Name,
			IP:          d.IP,
			MAC:         d.MAC,
			Vendor:      d.Vendor,
			Role:        d.Role,
			Reachable:   d.Reachable,
			UpRate:      FormatRate(d.UpRate),
			DownRate:    FormatRate(d.DownRate),
			UpLimit:     FormatLimit(d.UpLimit),
			DownLimit:   FormatLimit(d.DownLimit),
			UpLimitKB:   KbitToKB(d.UpLimit),
			DownLimitKB: KbitToKB(d.DownLimit),
			TotalUp:     FormatBytes(d.BytesSent),
			TotalDown:   FormatBytes(d.BytesRecv),
			State:       state,
			Blocked:     d.Blocked,
		})
	}
	sortDevices(view.Devices)
	return view
}

func sortDevices(out []Device) {
	sort.Slice(out, func(i, j int) bool {
		a, b := net.ParseIP(out[i].IP).To4(), net.ParseIP(out[j].IP).To4()
		if a == nil || b == nil {
			return out[i].IP < out[j].IP
		}
		if c := bytes.Compare(a, b); c != 0 {
			return c < 0
		}
		return out[i].MAC < out[j].MAC
	})
}
