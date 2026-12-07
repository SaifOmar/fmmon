package pages

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo/plugins/glass"
	"github.com/egoist/mygo/ui"
	"github.com/saif/spoofer/desktop/design"
	"github.com/saif/spoofer/desktop/viewmodel"
)

type ControlState struct {
	Up           string
	Down         string
	UpUnit       string
	DownUnit     string
	BlockPending *bool
}

type DevicesModel struct {
	StartupErr    string
	Sent          string
	Received      string
	Consumption   string
	Days          []string
	ViewDay       string
	Devices       []viewmodel.Device
	OnSelectDay   func(string)
	OnSave        func()
	OnClear       func()
	OnLoadPrev    func()
	OnRename      func(mac, name string)
	OnToggleBlock func(mac, ip string, blocked bool)
	OnRateChange  func(mac, ip, dir, value, unit string)
	OnUnitChange  func(mac, ip, dir, value, unit string)
	Control       func(mac string) *ControlState
}

func Devices(c *ui.Context, p design.Palette, m DevicesModel) {
	t := c.Theme()

	if m.StartupErr != "" {
		ui.Row(c).FillWidth().Padding(12, 16).Gap(10).Radius(p.RadiusCard).AlignItems(ui.Center).
			Material(glass.Glass{Tint: p.DangerGlass}).Children(func() {
			ui.Icon(c, design.IconAlert).Size(16, 16).TextColor(p.Danger)
			ui.Text(c, m.StartupErr).FontSize(t.FontSize - 1).FontWeight(550).TextColor(p.Danger).Grow(1)
		})
	}

	statRow(c, p, m)
	toolbarRow(c, p, m)

	host, gateway, reachable, unreachable := splitDevices(m.Devices)

	sectionHeader(c, p, "Network", -1)
	ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Stretch).Children(func() {
		roleCard(c, p, "Host", design.IconHost, p.Accent, p.AccentTint, host)
		roleCard(c, p, "Gateway", design.IconGateway, p.Warn, p.WarnTint, gateway)
	})

	sectionHeader(c, p, "Devices", len(reachable))
	deviceList(c, p, reachable, m, "No reachable devices yet.")

	if len(unreachable) > 0 || m.ViewDay != "" {
		sectionHeader(c, p, "Unreachable", len(unreachable))
		deviceList(c, p, unreachable, m, "No unreachable devices.")
	}
}

func statRow(c *ui.Context, p design.Palette, m DevicesModel) {
	ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Stretch).Children(func() {
		statCard(c, p, "Sent", valueOrDash(m.Sent), "Upload traffic", design.IconUpload, p.Accent, p.AccentTint)
		statCard(c, p, "Received", valueOrDash(m.Received), "Download traffic", design.IconDownload, p.Success, p.SuccessTint)
		statCard(c, p, "Consumption", valueOrDash(m.Consumption), "2× upload + download", design.IconGauge, p.Purple, p.PurpleTint)
	})
}

func statCard(c *ui.Context, p design.Palette, label, value, sub string, icon *ui.SVG, color, tint ui.Color) {
	t := c.Theme()
	ui.Column(c).Grow(1).Basis(0).Padding(16, 18).Gap(10).Radius(p.RadiusCard).
		Background(p.Surface).Border(1, p.Border).Shadow(0, 2, 10, 0, p.Shadow).Children(func() {
		ui.Row(c).FillWidth().AlignItems(ui.Center).Justify(ui.SpaceBetween).Children(func() {
			ui.Text(c, label).FontSize(t.FontSize - 1).FontWeight(600).TextColor(p.TextMuted).SingleLine()
			ui.Row(c).Size(28, 28).Radius(9).Background(tint).AlignItems(ui.Center).Justify(ui.Center).Children(func() {
				ui.Icon(c, icon).Size(14, 14).TextColor(color)
			})
		})
		ui.Column(c).Gap(2).Children(func() {
			ui.Text(c, value).FontSize(t.FontSize + 9).FontWeight(700).TextColor(p.Text).SingleLine()
			ui.Text(c, sub).FontSize(t.FontSize - 3).TextColor(p.TextSoft).SingleLine()
		})
	})
}

func toolbarRow(c *ui.Context, p design.Palette, m DevicesModel) {
	t := c.Theme()
	ui.Row(c).FillWidth().Gap(12).AlignItems(ui.Center).Justify(ui.SpaceBetween).Children(func() {
		dayOptions := make([]string, 0, len(m.Days)+1)
		dayOptions = append(dayOptions, "Live")
		dayOptions = append(dayOptions, m.Days...)
		selected := "Live"
		if m.ViewDay != "" {
			selected = m.ViewDay
		}

		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "History").FontSize(t.FontSize - 2).FontWeight(600).TextColor(p.TextMuted).SingleLine()
			if glassSelect(c.Key("day-select"), p, &selected, dayOptions, design.IconCalendar, 148) {
				if selected == "Live" {
					m.OnSelectDay("")
				} else {
					m.OnSelectDay(selected)
				}
			}
		})

		if m.ViewDay == "" {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				if glassActionButton(c.Key("btn-load-prev"), p, design.IconHistory, "Load previous", ui.Color{}, p.Text, "Load previous session from disk") {
					m.OnLoadPrev()
				}
				if glassActionButton(c.Key("btn-clear"), p, design.IconTrash, "Clear", p.DangerGlass, p.Danger, "Save and clear current session") {
					m.OnClear()
				}
				if glassActionButton(c.Key("btn-save"), p, design.IconSave, "Save", p.AccentGlass, p.AccentText, "Save current session snapshot") {
					m.OnSave()
				}
			})
		}
	})
}

func glassActionButton(c *ui.Context, p design.Palette, icon *ui.SVG, label string, tint, fg ui.Color, tip string) bool {
	t := c.Theme()
	btn := ui.ButtonBase(c).Padding(7, 13).Gap(6).Radius(p.RadiusPill).AlignItems(ui.Center).
		Cursor(ui.CursorPointer).Tooltip(tip).
		Material(glass.Glass{Tint: tint, Interactive: true})
	btn.Children(func() {
		ui.Icon(c, icon).Size(13, 13).TextColor(fg)
		ui.Text(c, label).FontSize(t.FontSize - 2).FontWeight(600).TextColor(fg).SingleLine()
	})
	return btn.Clicked()
}

func glassSelect(c *ui.Context, p design.Palette, selected *string, options []string, leadingIcon *ui.SVG, width float32) bool {
	t := c.Theme()
	sel := ui.SelectBase(c, selected)
	sel.Trigger.Padding(6, 11).Gap(7).Radius(p.RadiusPill).AlignItems(ui.Center).
		Justify(ui.SpaceBetween).Cursor(ui.CursorPointer).
		Material(glass.Glass{Interactive: true})
	if width > 0 {
		sel.Trigger.Width(width)
	}
	sel.Trigger.Children(func() {
		ui.Row(c).Gap(6).AlignItems(ui.Center).MinWidth(0).Children(func() {
			if leadingIcon != nil {
				ui.Icon(c, leadingIcon).Size(13, 13).TextColor(p.Accent)
			}
			ui.Text(c, *selected).FontSize(t.FontSize - 2).FontWeight(600).TextColor(p.Text).SingleLine()
		})
		ui.Icon(c, design.IconChevronDown).Size(12, 12).TextColor(p.TextMuted)
	})
	sel.Popup(func(panel ui.Element) {
		panel.Margin(6, 0, 0, 0).Padding(5).Radius(14).MaxHeight(260).
			Material(glass.Glass{})
		ui.Scroll(c).Shrink(1).Gap(2).Children(func() {
			for _, opt := range options {
				item := sel.Item(opt).Padding(6, 10).Radius(9).Cursor(ui.CursorPointer)
				fg := p.Text
				switch {
				case item.Highlighted():
					item.Background(p.Accent)
					fg = p.AccentText
				case opt == *selected:
					item.Background(p.AccentTint)
					fg = p.Accent
				}
				item.Children(func() {
					ui.Text(c, opt).FontSize(t.FontSize - 2).FontWeight(550).TextColor(fg).SingleLine()
				})
			}
		})
	})
	return sel.Trigger.Changed()
}

func sectionHeader(c *ui.Context, p design.Palette, title string, count int) {
	t := c.Theme()
	ui.Row(c).Gap(8).AlignItems(ui.Center).Padding(2, 2, 0, 2).Children(func() {
		ui.Text(c, title).FontSize(t.FontSize - 1).FontWeight(700).TextColor(p.Text).SingleLine()
		if count >= 0 {
			ui.Row(c).Padding(2, 8).Radius(p.RadiusPill).Background(p.SurfaceAlt).Border(1, p.Divider).Children(func() {
				ui.Text(c, fmt.Sprintf("%d", count)).FontSize(t.FontSize - 3).FontWeight(600).TextColor(p.TextMuted).SingleLine()
			})
		}
	})
}

func roleCard(c *ui.Context, p design.Palette, role string, icon *ui.SVG, color, tint ui.Color, d *viewmodel.Device) {
	t := c.Theme()
	ui.Column(c).Grow(1).Basis(0).Padding(15, 18).Gap(8).Radius(p.RadiusCard).
		Background(p.Surface).Border(1, p.Border).Shadow(0, 2, 10, 0, p.Shadow).Children(func() {
		ui.Row(c).FillWidth().AlignItems(ui.Center).Justify(ui.SpaceBetween).Children(func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Row(c).Size(26, 26).Radius(8).Background(tint).AlignItems(ui.Center).Justify(ui.Center).Children(func() {
					ui.Icon(c, icon).Size(13, 13).TextColor(color)
				})
				ui.Text(c, role).FontSize(t.FontSize - 2).FontWeight(700).TextColor(color).SingleLine()
			})
			if d != nil && d.Reachable {
				statePill(c, p, "online")
			}
		})
		if d == nil {
			ui.Text(c, "Not detected").FontSize(t.FontSize - 2).TextColor(p.TextMuted)
			return
		}
		ui.Column(c).Gap(3).Children(func() {
			ui.Text(c, valueOrDash(d.Name)).FontSize(t.FontSize).FontWeight(600).TextColor(p.Text).SingleLine()
			ui.Text(c, fmt.Sprintf("%s  ·  %s", valueOrDash(d.IP), valueOrDash(d.MAC))).
				Font("monospace").FontSize(t.FontSize - 3).TextColor(p.TextMuted).SingleLine()
		})
		ui.Row(c).FillWidth().Justify(ui.SpaceBetween).AlignItems(ui.Center).Padding(2, 0, 0, 0).Children(func() {
			ui.Text(c, fmt.Sprintf("↓ %s   ↑ %s", d.DownRate, d.UpRate)).FontSize(t.FontSize - 2).FontWeight(550).TextColor(p.TextMuted).SingleLine()
			ui.Text(c, fmt.Sprintf("Total ↓ %s  ↑ %s", d.TotalDown, d.TotalUp)).FontSize(t.FontSize - 3).TextColor(p.TextSoft).SingleLine()
		})
	})
}

func deviceList(c *ui.Context, p design.Palette, devices []viewmodel.Device, m DevicesModel, emptyMsg string) {
	t := c.Theme()
	if len(devices) == 0 {
		ui.Row(c).FillWidth().Padding(22, 20).Radius(p.RadiusCard).AlignItems(ui.Center).Justify(ui.Center).
			Background(p.Surface).Border(1, p.Border).Shadow(0, 2, 10, 0, p.Shadow).Children(func() {
			msg := emptyMsg
			if m.ViewDay != "" {
				msg = "No devices saved for this day."
			}
			ui.Text(c, msg).FontSize(t.FontSize - 1).TextColor(p.TextMuted)
		})
		return
	}
	ui.Column(c).FillWidth().Radius(p.RadiusCard).Clip().
		Background(p.Surface).Border(1, p.Border).Shadow(0, 2, 10, 0, p.Shadow).Children(func() {
		for i := range devices {
			d := devices[i]
			if i > 0 {
				ui.Box(c).FillWidth().Height(1).Background(p.Divider)
			}
			deviceRow(c.Key("dev-"+d.MAC), p, d, m)
		}
	})
}

func deviceRow(c *ui.Context, p design.Palette, d viewmodel.Device, m DevicesModel) {
	t := c.Theme()
	name := valueOrDash(d.Name)
	cs := m.Control(d.MAC)
	readOnly := m.ViewDay != ""

	row := ui.Row(c).FillWidth().Padding(13, 16).Gap(14).AlignItems(ui.Center)
	if row.Hovered() {
		row.Background(p.SurfaceHover)
	}
	row.Children(func() {
		ui.Column(c).Grow(1).MinWidth(0).Gap(4).Children(func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Wrap().Children(func() {
				if readOnly {
					ui.Text(c, name).FontSize(t.FontSize).FontWeight(600).TextColor(p.Text).SingleLine()
				} else {
					editable := d.Name
					if editable == "" {
						editable = name
					}
					ed := ui.EditableText(c.Key("name-"+d.MAC), &editable).
						FontSize(t.FontSize).FontWeight(600).TextColor(p.Text).
						Tooltip("Double-click to rename")
					if ed.Changed() {
						trimmed := strings.TrimSpace(editable)
						if trimmed != "" && trimmed != d.Name {
							m.OnRename(d.MAC, trimmed)
						}
					}
				}
				for _, s := range d.State {
					statePill(c, p, s)
				}
				if d.DownLimit != "" {
					capPill(c, p, "↓ "+d.DownLimit)
				}
				if d.UpLimit != "" {
					capPill(c, p, "↑ "+d.UpLimit)
				}
			})

			meta := fmt.Sprintf("%s  ·  %s", valueOrDash(d.IP), valueOrDash(d.MAC))
			if d.Vendor != "" && d.Vendor != d.Name {
				meta += "  ·  " + d.Vendor
			}
			ui.Text(c, meta).Font("monospace").FontSize(t.FontSize - 3).TextColor(p.TextMuted).SingleLine()

			ui.Row(c).Gap(14).AlignItems(ui.Center).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "↓ "+d.DownRate).FontSize(t.FontSize - 2).FontWeight(600).TextColor(p.Success).SingleLine()
					ui.Text(c, "↑ "+d.UpRate).FontSize(t.FontSize - 2).FontWeight(600).TextColor(p.Accent).SingleLine()
				})
				ui.Text(c, fmt.Sprintf("Total  ↓ %s  ·  ↑ %s", d.TotalDown, d.TotalUp)).
					FontSize(t.FontSize - 3).TextColor(p.TextSoft).SingleLine()
			})
		})

		if !readOnly {
			ui.Row(c).Gap(10).AlignItems(ui.Center).Shrink(0).Children(func() {
				rateCapsule(c.Key("down-"+d.MAC), p, "↓", d, cs.Down, cs.DownUnit, "down", m)
				rateCapsule(c.Key("up-"+d.MAC), p, "↑", d, cs.Up, cs.UpUnit, "up", m)

				blocked := d.Blocked
				if cs.BlockPending != nil {
					blocked = *cs.BlockPending
				}
				ui.Row(c).Padding(5, 10).Gap(7).Radius(p.RadiusPill).
					Background(p.Surface).Border(1, p.Divider).AlignItems(ui.Center).Children(func() {
					lblColor := p.TextMuted
					if blocked {
						lblColor = p.Danger
					}
					ui.Text(c, "Block").FontSize(t.FontSize - 2).FontWeight(600).TextColor(lblColor).SingleLine()
					dangerTheme := *t
					dangerTheme.Accent = p.Danger
					dangerTheme.InactiveAccent = p.Danger
					ui.Themed(c, &dangerTheme).Background(ui.Transparent).Children(func() {
						sw := ui.Switch(c.Key("block-"+d.MAC), &blocked).Size(32, 18).Label("Block " + name)
						if sw.Changed() {
							m.OnToggleBlock(d.MAC, d.IP, blocked)
						}
					})
				})
			})
		}
	})
}

func rateCapsule(c *ui.Context, p design.Palette, arrow string, d viewmodel.Device, value, unit, dir string, m DevicesModel) {
	t := c.Theme()
	v := value
	u := unit
	if u == "" {
		u = "kb"
	}
	arrowColor := p.Success
	if dir == "up" {
		arrowColor = p.Accent
	}

	ui.Row(c).Padding(3, 4, 3, 9).Gap(5).Radius(p.RadiusPill).
		Background(p.InputBG).Border(1, p.InputBorder).AlignItems(ui.Center).Children(func() {
		ui.Text(c, arrow).FontSize(t.FontSize - 1).FontWeight(700).TextColor(arrowColor).SingleLine()
		in := ui.TextInputBase(c.Key("val"), &v).Width(42).Padding(3, 3).
			FontSize(t.FontSize - 2).TextColor(p.Text).Placeholder("0").PlaceholderColor(p.TextSoft)
		if in.Changed() {
			m.OnRateChange(d.MAC, d.IP, dir, v, u)
		}
		ui.Box(c).Width(1).Height(14).Background(p.Divider)
		if compactUnitSelect(c.Key("unit"), p, &u) {
			m.OnUnitChange(d.MAC, d.IP, dir, v, u)
		}
	})
}

func compactUnitSelect(c *ui.Context, p design.Palette, selected *string) bool {
	t := c.Theme()
	sel := ui.SelectBase(c, selected)
	sel.Trigger.Width(48).Padding(3, 7).Gap(3).Radius(p.RadiusPill).
		Background(p.SurfaceAlt).AlignItems(ui.Center).Justify(ui.SpaceBetween).Cursor(ui.CursorPointer)
	sel.Trigger.Children(func() {
		ui.Text(c, *selected).FontSize(t.FontSize - 3).FontWeight(600).TextColor(p.TextMuted).SingleLine()
		ui.Icon(c, design.IconChevronDown).Size(10, 10).TextColor(p.TextSoft)
	})
	sel.Popup(func(panel ui.Element) {
		panel.Margin(4, 0, 0, 0).Padding(4).Radius(12).Width(64).
			Material(glass.Glass{})
		for _, opt := range []string{"kb", "mb", "gb"} {
			item := sel.Item(opt).Padding(5, 8).Radius(7).Cursor(ui.CursorPointer)
			fg := p.Text
			switch {
			case item.Highlighted():
				item.Background(p.Accent)
				fg = p.AccentText
			case opt == *selected:
				item.Background(p.AccentTint)
				fg = p.Accent
			}
			item.Children(func() {
				ui.Text(c, opt).FontSize(t.FontSize - 2).FontWeight(600).TextColor(fg).SingleLine()
			})
		}
	})
	return sel.Trigger.Changed()
}

func splitDevices(devices []viewmodel.Device) (host, gateway *viewmodel.Device, reachable, unreachable []viewmodel.Device) {
	for i := range devices {
		d := devices[i]
		switch d.Role {
		case "host":
			host = &d
		case "gateway":
			gateway = &d
		default:
			if d.Reachable {
				reachable = append(reachable, d)
			} else {
				unreachable = append(unreachable, d)
			}
		}
	}
	return
}

func statePill(c *ui.Context, p design.Palette, state string) {
	t := c.Theme()
	bg := p.SurfaceAlt
	fg := p.TextMuted
	border := p.Divider
	label := state
	switch state {
	case "host":
		bg, fg, border = p.AccentTint, p.Accent, p.Accent.Alpha(0.28)
	case "gateway":
		bg, fg, border = p.WarnTint, p.Warn, p.WarnBorder
	case "blocked":
		bg, fg, border = p.DangerTint, p.Danger, p.Danger.Alpha(0.32)
	case "reachable", "online":
		label = "online"
		bg, fg, border = p.SuccessTint, p.Success, p.SuccessBorder
	case "unreachable":
		bg, fg, border = p.SurfaceAlt, p.TextSoft, p.Divider
	}
	ui.Row(c).Padding(2, 8).Radius(p.RadiusPill).Background(bg).Border(1, border).AlignItems(ui.Center).Children(func() {
		ui.Text(c, label).FontSize(t.FontSize - 3).FontWeight(600).TextColor(fg).SingleLine()
	})
}

func capPill(c *ui.Context, p design.Palette, label string) {
	t := c.Theme()
	ui.Row(c).Padding(2, 8).Radius(p.RadiusPill).Background(p.WarnTint).Border(1, p.WarnBorder).AlignItems(ui.Center).Children(func() {
		ui.Text(c, "cap "+label).FontSize(t.FontSize - 3).FontWeight(600).TextColor(p.Warn).SingleLine()
	})
}

func valueOrDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
