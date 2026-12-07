package desktop

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/saif/spoofer/desktop/viewmodel"
	"github.com/saif/spoofer/engine"
)

type Unit string

const (
	UnitKB Unit = "kb"
	UnitMB Unit = "mb"
	UnitGB Unit = "gb"
)

var unitToKb = map[Unit]float64{UnitKB: 1, UnitMB: 1000, UnitGB: 1000 * 1000}

type DeviceControl struct {
	Up           string
	Down         string
	UpUnit       Unit
	DownUnit     Unit
	Seeded       bool
	AppliedUp    *float64
	AppliedDown  *float64
	BlockPending *bool

	mu        sync.Mutex
	upTimer   *time.Timer
	downTimer *time.Timer
}

type App struct {
	Window *mygo.Window
	Router *ui.Router

	Engine     *engine.Engine
	StartupErr string

	Devices     []viewmodel.Device
	Sent        string
	Received    string
	Consumption string

	Days    []string
	ViewDay string
	History viewmodel.Day

	Selected string
	Iface    string
	IPFwd    bool
	IfaceFwd bool

	toastMu      sync.Mutex
	pendingToast string

	controlsMu sync.Mutex
	controls   map[string]*DeviceControl
}

func New(eng *engine.Engine, startupErr string) *App {
	return &App{
		Engine:     eng,
		StartupErr: startupErr,
		Selected:   "devices",
		Router:     ui.NewRouter("/devices"),
		controls:   map[string]*DeviceControl{},
	}
}

func (a *App) Notify(msg string) {
	a.toastMu.Lock()
	a.pendingToast = msg
	a.toastMu.Unlock()
	if a.Window != nil {
		a.Window.Update(func() {})
	}
}

func (a *App) takeToast() string {
	a.toastMu.Lock()
	defer a.toastMu.Unlock()
	msg := a.pendingToast
	a.pendingToast = ""
	return msg
}

func (a *App) Start() {
	a.refreshMeta()
	a.refresh()
	go a.pollLoop()
}

func (a *App) pollLoop() {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	for range t.C {
		a.refresh()
	}
}

func (a *App) refreshMeta() {
	if a.Engine == nil {
		return
	}
	a.Iface = a.Engine.Host.IfaceFriendly
	a.IPFwd = engine.GetIpFwdState()
	a.IfaceFwd = engine.GetNetworkForwardState([]string{a.Engine.Host.Interface, a.Engine.Host.IfaceFriendly}) == engine.FORWARD_ACCEPT
	a.Days = a.Engine.Days()
}

func (a *App) refresh() {
	if a.Engine == nil || a.Window == nil {
		return
	}
	found := a.Engine.DevicesSnapshot()
	gwIP, _, gwFound := engine.Gateway()
	hostIP := a.Engine.Host.IP
	devices := viewmodel.DevicesFromSnapshot(found, hostIP, gwIP, gwFound)

	var sent, received string
	if a.Engine.Devices.TotalSent != nil && a.Engine.Devices.TotalRecieved != nil {
		sent = viewmodel.FormatBytes(*a.Engine.Devices.TotalSent)
		received = viewmodel.FormatBytes(*a.Engine.Devices.TotalRecieved)
	}
	consumption := viewmodel.FormatConsumption(sent, received)
	days := a.Engine.Days()
	iface := a.Engine.Host.IfaceFriendly
	ipfwd := engine.GetIpFwdState()
	ifaceFwd := engine.GetNetworkForwardState([]string{a.Engine.Host.Interface, a.Engine.Host.IfaceFriendly}) == engine.FORWARD_ACCEPT

	a.Window.Update(func() {
		a.Devices = devices
		a.Sent = sent
		a.Received = received
		a.Consumption = consumption
		a.Days = days
		a.Iface = iface
		a.IPFwd = ipfwd
		a.IfaceFwd = ifaceFwd
		if a.ViewDay != "" {
			snap, ok := a.Engine.Day(a.ViewDay)
			a.History = viewmodel.DayFromSnapshot(snap, ok)
		}
	})
}

func (a *App) Control(mac string) *DeviceControl {
	a.controlsMu.Lock()
	defer a.controlsMu.Unlock()
	c, ok := a.controls[mac]
	if !ok {
		c = &DeviceControl{UpUnit: UnitKB, DownUnit: UnitKB}
		a.controls[mac] = c
	}
	return c
}

func (a *App) resetControls() {
	a.controlsMu.Lock()
	defer a.controlsMu.Unlock()
	for _, c := range a.controls {
		c.mu.Lock()
		if c.upTimer != nil {
			c.upTimer.Stop()
		}
		if c.downTimer != nil {
			c.downTimer.Stop()
		}
		c.mu.Unlock()
	}
	a.controls = map[string]*DeviceControl{}
}

func (a *App) reseedControls() {
	a.controlsMu.Lock()
	defer a.controlsMu.Unlock()
	for _, c := range a.controls {
		c.mu.Lock()
		c.Seeded = false
		c.mu.Unlock()
	}
}

func (a *App) SeedControl(d viewmodel.Device) {
	c := a.Control(d.MAC)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Seeded {
		return
	}
	ladder := func(kb float64) (string, Unit) {
		if kb >= 1000*1000 {
			return fmt.Sprintf("%.0f", kb/1000/1000), UnitGB
		}
		if kb >= 1000 {
			return fmt.Sprintf("%.0f", kb/1000), UnitMB
		}
		return fmt.Sprintf("%.0f", kb), UnitKB
	}
	if d.UpLimitKB > 0 {
		c.Up, c.UpUnit = ladder(d.UpLimitKB)
	}
	if d.DownLimitKB > 0 {
		c.Down, c.DownUnit = ladder(d.DownLimitKB)
	}
	if d.UpLimitKB > 0 || d.DownLimitKB > 0 {
		c.Seeded = true
	}
}

func (a *App) SetViewDay(day string) {
	a.ViewDay = day
	if day == "" {
		a.History = viewmodel.Day{}
		go a.refresh()
		return
	}
	if a.Engine == nil {
		return
	}
	snap, ok := a.Engine.Day(day)
	a.History = viewmodel.DayFromSnapshot(snap, ok)
}

func (a *App) Save() {
	if a.Engine == nil {
		return
	}
	if err := a.Engine.SaveCurrent(); err != nil {
		a.Notify("Save failed: " + err.Error())
		return
	}
	a.refresh()
	a.Notify("Session saved")
}

func (a *App) Clear() {
	if a.Engine == nil {
		return
	}
	if err := a.Engine.Clear(); err != nil {
		a.Notify("Clear failed: " + err.Error())
		return
	}
	a.resetControls()
	a.refresh()
	a.Notify("Session cleared")
}

func (a *App) LoadPrev() {
	if a.Engine == nil {
		return
	}
	a.Engine.LoadPrevSession()
	a.reseedControls()
	a.refresh()
	a.Notify("Previous session loaded")
}

func (a *App) ToggleBlock(mac, ip string, blocked bool) {
	if a.Engine == nil {
		return
	}
	d, ok := a.Engine.DeviceByIP(ip)
	if !ok {
		return
	}
	c := a.Control(mac)
	c.mu.Lock()
	pending := blocked
	c.BlockPending = &pending
	c.mu.Unlock()
	if a.Window != nil {
		a.Window.Update(func() {})
	}
	go func() {
		var err error
		if blocked {
			err = a.Engine.BlockDevice(d)
		} else {
			err = a.Engine.UnblockDevice(d)
		}
		a.refresh()
		c.mu.Lock()
		c.BlockPending = nil
		c.mu.Unlock()
		if err != nil {
			a.Notify(err.Error())
		} else if a.Window != nil {
			a.Window.Update(func() {})
		}
	}()
}

func (a *App) Rename(mac, name string) error {
	if a.Engine == nil {
		return fmt.Errorf("engine unavailable")
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil
	}
	m, err := net.ParseMAC(mac)
	if err != nil {
		return err
	}
	go func() {
		a.Engine.ChangeDeviceName(m, trimmed)
		a.refresh()
	}()
	return nil
}

func (a *App) SendRateLimit(mac, ip, dir, raw string, unit Unit) {
	if a.Engine == nil {
		return
	}
	trimmed := strings.TrimSpace(raw)
	var value float64
	if trimmed != "" {
		v, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || v < 0 {
			return
		}
		value = v
	}
	scale := unitToKb[unit]
	if scale == 0 {
		scale = 1
	}
	rate := value * 8 * scale

	c := a.Control(mac)
	c.mu.Lock()
	var applied *float64
	if dir == "up" {
		applied = c.AppliedUp
	} else {
		applied = c.AppliedDown
	}
	if applied != nil && *applied == rate {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	go func() {
		if err := a.Engine.RateLimitDevice(ip, dir, rate); err != nil {
			a.Notify(err.Error())
			return
		}
		c.mu.Lock()
		v := rate
		if dir == "up" {
			c.AppliedUp = &v
		} else {
			c.AppliedDown = &v
		}
		c.mu.Unlock()
		a.refresh()
	}()
}

func (a *App) ScheduleRateLimit(mac, ip, dir string) {
	c := a.Control(mac)
	c.mu.Lock()
	defer c.mu.Unlock()

	var timer **time.Timer
	var raw string
	var unit Unit
	if dir == "up" {
		timer = &c.upTimer
		raw = c.Up
		unit = c.UpUnit
	} else {
		timer = &c.downTimer
		raw = c.Down
		unit = c.DownUnit
	}
	if *timer != nil {
		(*timer).Stop()
	}
	r := raw
	u := unit
	*timer = time.AfterFunc(500*time.Millisecond, func() {
		a.SendRateLimit(mac, ip, dir, r, u)
	})
}

func (a *App) CurrentDevices() []viewmodel.Device {
	if a.ViewDay != "" {
		return a.History.Devices
	}
	return a.Devices
}

func (a *App) CurrentSent() string {
	if a.ViewDay != "" {
		return a.History.Sent
	}
	return a.Sent
}

func (a *App) CurrentReceived() string {
	if a.ViewDay != "" {
		return a.History.Received
	}
	return a.Received
}

func (a *App) CurrentConsumption() string {
	return viewmodel.FormatConsumption(a.CurrentSent(), a.CurrentReceived())
}

func (a *App) ReachableCount() int {
	n := 0
	for _, d := range a.CurrentDevices() {
		if d.Role == "" && d.Reachable {
			n++
		}
	}
	return n
}
