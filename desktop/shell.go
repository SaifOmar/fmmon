package desktop

import (
	"fmt"

	"github.com/egoist/mygo/plugins/glass"
	"github.com/egoist/mygo/ui"
	"github.com/saif/spoofer/desktop/design"
	"github.com/saif/spoofer/desktop/pages"
)

func (a *App) View(c *ui.Context) {
	p := design.ApplyTheme(c)
	if msg := a.takeToast(); msg != "" {
		c.Toast(msg)
	}

	ui.Row(c).Fill().AlignItems(ui.Stretch).Background(p.BG).Children(func() {
		a.sidebar(c, p)
		a.mainPane(c, p)
	})
}

func (a *App) sidebar(c *ui.Context, p design.Palette) {
	t := c.Theme()
	ui.Column(c).Width(224).Shrink(0).Margin(12, 0, 12, 12).Radius(18).
		Material(glass.Glass{}).Clip().Children(func() {
		ui.Row(c).Padding(16, 16, 14, 16).Gap(11).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Size(32, 32).Radius(9).
				Background(p.AccentTint).Border(1, p.Accent.Alpha(0.22)).
				AlignItems(ui.Center).Justify(ui.Center).Children(func() {
				ui.Icon(c, design.IconBrand).Size(19, 19).TextColor(p.Accent)
			})
			ui.Column(c).Gap(1).Children(func() {
				ui.Text(c, "fmmon").FontSize(t.FontSize + 1).FontWeight(700).TextColor(p.Text).SingleLine()
				ui.Text(c, "Network Monitor").FontSize(t.FontSize - 3).TextColor(p.TextSoft).SingleLine()
			})
		})

		ui.Box(c).Height(1).Margin(0, 14, 6, 14).Background(p.Divider)

		ui.Column(c).Grow(1).Padding(6, 10).Gap(14).Children(func() {
			a.navSection(c, p, "MONITOR", func() {
				a.navItem(c, p, "devices", "/devices", "Devices", design.IconDevices, a.ReachableCount())
				a.navItem(c, p, "activity", "/activity", "Activity", design.IconActivity, -1)
			})
			a.navSection(c, p, "CONTROL", func() {
				a.navItem(c, p, "rules", "/rules", "Rules", design.IconRules, -1)
				a.navItem(c, p, "settings", "/settings", "Settings", design.IconSettings, -1)
			})
		})

		ui.Column(c).Padding(10, 12, 12, 12).Children(func() {
			ui.Row(c).Padding(10, 12).Radius(12).Gap(8).AlignItems(ui.Center).
				Background(p.SurfaceAlt).Border(1, p.Divider).Children(func() {
				ui.Icon(c, design.IconNetwork).Size(14, 14).TextColor(p.Accent)
				ui.Column(c).Grow(1).MinWidth(0).Gap(1).Children(func() {
					ui.Text(c, valueOrDash(a.Iface)).FontSize(t.FontSize - 2).FontWeight(600).TextColor(p.Text).SingleLine()
					status := "Forwarding off"
					if a.IPFwd && a.IfaceFwd {
						status = "Forwarding active"
					}
					ui.Text(c, status).FontSize(t.FontSize - 3).TextColor(p.TextSoft).SingleLine()
				})
				dotColor := p.Warn
				if a.IPFwd && a.IfaceFwd {
					dotColor = p.Success
				}
				ui.Box(c).Size(7, 7).Radius(4).Background(dotColor).Shrink(0)
			})
		})
	})
}

func (a *App) navSection(c *ui.Context, p design.Palette, title string, fn func()) {
	t := c.Theme()
	ui.Column(c).Gap(3).Children(func() {
		ui.Text(c, title).FontSize(t.FontSize - 4).FontWeight(600).TextColor(p.TextSoft).
			Padding(0, 10, 4, 10).SingleLine()
		fn()
	})
}

func (a *App) navItem(c *ui.Context, p design.Palette, id, path, label string, icon *ui.SVG, count int) {
	t := c.Theme()
	active := a.Selected == id
	btn := ui.ButtonBase(c.Key("nav-"+id)).FillWidth().Padding(8, 11).Gap(9).Radius(11).
		AlignItems(ui.Center).Cursor(ui.CursorPointer)
	if active {
		btn.Background(p.AccentTint)
	} else if btn.Hovered() {
		btn.Background(p.SurfaceHover)
	}
	fg := p.TextMuted
	iconColor := p.TextSoft
	if active {
		fg = p.Accent
		iconColor = p.Accent
	} else if btn.Hovered() {
		fg = p.Text
		iconColor = p.Text
	}
	btn.Children(func() {
		ui.Icon(c, icon).Size(15, 15).TextColor(iconColor)
		ui.Text(c, label).FontSize(t.FontSize - 1).FontWeight(550).TextColor(fg).Grow(1).SingleLine()
		if count >= 0 {
			badgeBG := p.SurfaceAlt
			badgeFG := p.TextMuted
			if active {
				badgeBG = p.Accent.Alpha(0.18)
				badgeFG = p.Accent
			}
			ui.Row(c).Padding(1, 7).Radius(p.RadiusPill).Background(badgeBG).Children(func() {
				ui.Text(c, fmt.Sprintf("%d", count)).FontSize(t.FontSize - 3).FontWeight(600).TextColor(badgeFG).SingleLine()
			})
		}
	})
	if btn.Clicked() {
		a.Selected = id
		a.Router.Push(path)
	}
}

func (a *App) mainPane(c *ui.Context, p design.Palette) {
	ui.Box(c).Grow(1).MinWidth(0).Children(func() {
		ui.Scroll(c).Fill().Padding(76, 22, 26, 22).Gap(16).ScrollbarInsets(68, 0, 0).Children(func() {
			a.page(c, p)
		})

		ui.Box(c).Absolute().Top(0).Left(0).Right(0).Height(72).PassThrough().
			Material(glass.ScrollEdge{Background: p.BG})

		a.topbar(c, p)
	})
}

func (a *App) topbar(c *ui.Context, p design.Palette) {
	t := c.Theme()
	ui.Row(c).Absolute().Top(12).Left(20).Right(20).Height(50).Radius(25).Padding(0, 18).
		AlignItems(ui.Center).Justify(ui.SpaceBetween).
		Material(glass.Glass{}).Children(func() {
		ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Text(c, pageFromPath(a.Router.Path()).Title()).FontSize(t.FontSize + 2).FontWeight(700).TextColor(p.Text).SingleLine()
			if pageFromPath(a.Router.Path()) == PageDevices {
				if a.ViewDay == "" {
					modePill(c, p, "Live", p.Success, p.SuccessTint, p.SuccessBorder)
				} else {
					modePill(c, p, a.ViewDay, p.Accent, p.AccentTint, p.Accent.Alpha(0.24))
				}
			}
		})
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			statusPill(c, p, "iface", valueOrDash(a.Iface), a.Iface != "")
			statusPill(c, p, "ipfwd", onOff(a.IPFwd), a.IPFwd)
			statusPill(c, p, "ifacefwd", onOff(a.IfaceFwd), a.IfaceFwd)
		})
	})
}

func (a *App) page(c *ui.Context, p design.Palette) {
	switch pageFromPath(a.Router.Path()) {
	case PageDevices:
		pages.Devices(c, p, a.devicesPageModel())
	case PageActivity:
		pages.Placeholder(c, p, design.IconActivity, "Activity", "Traffic timelines and per-session history views will live here.")
	case PageRules:
		pages.Placeholder(c, p, design.IconRules, "Rules", "Persistent bandwidth and blocking rules are coming next.")
	case PageSettings:
		pages.Placeholder(c, p, design.IconSettings, "Settings", "Interface preferences and storage configuration will live here.")
	default:
		pages.Devices(c, p, a.devicesPageModel())
	}
}

func modePill(c *ui.Context, p design.Palette, label string, dot, bg, border ui.Color) {
	t := c.Theme()
	ui.Row(c).Padding(3, 10).Gap(6).Radius(p.RadiusPill).Background(bg).Border(1, border).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Size(6, 6).Radius(3).Background(dot)
		ui.Text(c, label).FontSize(t.FontSize - 2).FontWeight(600).TextColor(dot).SingleLine()
	})
}

func statusPill(c *ui.Context, p design.Palette, key, value string, ok bool) {
	t := c.Theme()
	dot := p.TextSoft
	if ok {
		dot = p.Success
	}
	ui.Row(c).Padding(4, 11).Gap(6).Radius(p.RadiusPill).
		Background(p.SurfaceAlt).Border(1, p.Divider).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Size(6, 6).Radius(3).Background(dot)
		ui.Text(c, key).FontSize(t.FontSize - 2).TextColor(p.TextSoft).SingleLine()
		ui.Text(c, value).FontSize(t.FontSize - 2).FontWeight(600).TextColor(p.Text).SingleLine()
	})
}

func valueOrDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func onOff(v bool) string {
	if v {
		return "On"
	}
	return "Off"
}
