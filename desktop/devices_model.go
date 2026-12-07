package desktop

import "github.com/saif/spoofer/desktop/pages"

func (a *App) devicesPageModel() pages.DevicesModel {
	devices := a.CurrentDevices()
	for _, d := range devices {
		a.SeedControl(d)
	}
	return pages.DevicesModel{
		StartupErr:  a.StartupErr,
		Sent:        a.CurrentSent(),
		Received:    a.CurrentReceived(),
		Consumption: a.CurrentConsumption(),
		Days:        a.Days,
		ViewDay:     a.ViewDay,
		Devices:     devices,
		OnSelectDay: func(day string) {
			if a.Window != nil {
				a.Window.Update(func() { a.SetViewDay(day) })
			} else {
				a.SetViewDay(day)
			}
		},
		OnSave:     func() { go a.Save() },
		OnClear:    func() { go a.Clear() },
		OnLoadPrev: func() { go a.LoadPrev() },
		OnRename: func(mac, name string) {
			_ = a.Rename(mac, name)
		},
		OnToggleBlock: func(mac, ip string, blocked bool) {
			a.ToggleBlock(mac, ip, blocked)
		},
		OnRateChange: func(mac, ip, dir, value, unit string) {
			c := a.Control(mac)
			c.mu.Lock()
			if dir == "up" {
				c.Up = value
			} else {
				c.Down = value
			}
			c.mu.Unlock()
			a.ScheduleRateLimit(mac, ip, dir)
		},
		OnUnitChange: func(mac, ip, dir, value, unit string) {
			c := a.Control(mac)
			c.mu.Lock()
			if dir == "up" {
				c.Up = value
				c.UpUnit = Unit(unit)
			} else {
				c.Down = value
				c.DownUnit = Unit(unit)
			}
			c.mu.Unlock()
			a.ScheduleRateLimit(mac, ip, dir)
		},
		Control: func(mac string) *pages.ControlState {
			c := a.Control(mac)
			c.mu.Lock()
			defer c.mu.Unlock()
			return &pages.ControlState{
				Up:           c.Up,
				Down:         c.Down,
				UpUnit:       string(c.UpUnit),
				DownUnit:     string(c.DownUnit),
				BlockPending: c.BlockPending,
			}
		},
	}
}
