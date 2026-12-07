package design

import "github.com/egoist/mygo/ui"

type Palette struct {
	Dark bool

	BG                         ui.Color
	Surface, SurfaceAlt        ui.Color
	SurfaceHover, SurfacePress ui.Color
	InputBG, InputBorder       ui.Color
	Border, Divider            ui.Color
	Shadow                     ui.Color
	Text, TextMuted, TextSoft  ui.Color

	Accent, AccentTint, AccentGlass, AccentText ui.Color
	Success, SuccessTint, SuccessBorder         ui.Color
	Danger, DangerTint, DangerGlass             ui.Color
	Warn, WarnTint, WarnBorder                  ui.Color
	Purple, PurpleTint                          ui.Color
	Selection                                   ui.Color

	RadiusCard    float32
	RadiusControl float32
	RadiusPill    float32
}

func For(dark bool) Palette {
	if dark {
		return Palette{
			Dark:          true,
			BG:            ui.Hex("#141518"),
			Surface:       ui.Hex("#1c1d21"),
			SurfaceAlt:    ui.Hex("#24262b"),
			SurfaceHover:  ui.RGBA(255, 255, 255, 0.035),
			SurfacePress:  ui.RGBA(255, 255, 255, 0.07),
			InputBG:       ui.Hex("#16171b"),
			InputBorder:   ui.RGBA(255, 255, 255, 0.09),
			Border:        ui.RGBA(255, 255, 255, 0.07),
			Divider:       ui.RGBA(255, 255, 255, 0.06),
			Shadow:        ui.RGBA(0, 0, 0, 0.22),
			Text:          ui.Hex("#eceef2"),
			TextMuted:     ui.Hex("#9ca3b0"),
			TextSoft:      ui.Hex("#767e8d"),
			Accent:        ui.Hex("#4d94e6"),
			AccentTint:    ui.RGBA(77, 148, 230, 0.14),
			AccentGlass:   ui.RGBA(56, 124, 214, 0.62),
			AccentText:    ui.Hex("#ffffff"),
			Success:       ui.Hex("#38b887"),
			SuccessTint:   ui.RGBA(56, 184, 135, 0.13),
			SuccessBorder: ui.RGBA(56, 184, 135, 0.24),
			Danger:        ui.Hex("#e06363"),
			DangerTint:    ui.RGBA(224, 99, 99, 0.13),
			DangerGlass:   ui.RGBA(224, 99, 99, 0.18),
			Warn:          ui.Hex("#d9a34a"),
			WarnTint:      ui.RGBA(217, 163, 74, 0.13),
			WarnBorder:    ui.RGBA(217, 163, 74, 0.24),
			Purple:        ui.Hex("#9580d9"),
			PurpleTint:    ui.RGBA(149, 128, 217, 0.13),
			Selection:     ui.RGBA(77, 148, 230, 0.26),
			RadiusCard:    16,
			RadiusControl: 10,
			RadiusPill:    999,
		}
	}
	return Palette{
		Dark:          false,
		BG:            ui.Hex("#f2f3f6"),
		Surface:       ui.Hex("#ffffff"),
		SurfaceAlt:    ui.Hex("#f5f6f8"),
		SurfaceHover:  ui.RGBA(15, 23, 42, 0.03),
		SurfacePress:  ui.RGBA(15, 23, 42, 0.06),
		InputBG:       ui.Hex("#f5f6f8"),
		InputBorder:   ui.RGBA(15, 23, 42, 0.10),
		Border:        ui.RGBA(15, 23, 42, 0.07),
		Divider:       ui.RGBA(15, 23, 42, 0.06),
		Shadow:        ui.RGBA(15, 23, 42, 0.05),
		Text:          ui.Hex("#181b22"),
		TextMuted:     ui.Hex("#555d6e"),
		TextSoft:      ui.Hex("#788194"),
		Accent:        ui.Hex("#2573d8"),
		AccentTint:    ui.RGBA(37, 115, 216, 0.11),
		AccentGlass:   ui.RGBA(37, 115, 216, 0.86),
		AccentText:    ui.Hex("#ffffff"),
		Success:       ui.Hex("#1a8f63"),
		SuccessTint:   ui.RGBA(26, 143, 99, 0.11),
		SuccessBorder: ui.RGBA(26, 143, 99, 0.22),
		Danger:        ui.Hex("#c93b3b"),
		DangerTint:    ui.RGBA(201, 59, 59, 0.10),
		DangerGlass:   ui.RGBA(201, 59, 59, 0.14),
		Warn:          ui.Hex("#b56b16"),
		WarnTint:      ui.RGBA(181, 107, 22, 0.11),
		WarnBorder:    ui.RGBA(181, 107, 22, 0.22),
		Purple:        ui.Hex("#6d52c9"),
		PurpleTint:    ui.RGBA(109, 82, 201, 0.11),
		Selection:     ui.RGBA(37, 115, 216, 0.20),
		RadiusCard:    16,
		RadiusControl: 10,
		RadiusPill:    999,
	}
}

func ApplyTheme(c *ui.Context) Palette {
	base := c.Theme()
	p := For(base.Dark)
	t := *base.WithAccent(p.Accent)
	t.Background = p.BG
	t.Surface = p.InputBG
	t.SurfaceHover = p.SurfaceHover
	t.SurfacePressed = p.SurfacePress
	t.Border = p.InputBorder
	t.Text = p.Text
	t.TextMuted = p.TextMuted
	t.Danger = p.Danger
	t.Success = p.Success
	t.Warning = p.Warn
	t.Radius = p.RadiusControl
	t.InactiveAccent = p.Accent
	c.SetTheme(&t)
	return p
}

func svgIcon(body string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">` + body + `</svg>`))
}

var (
	IconBrand       = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><g fill="none" stroke="currentColor" stroke-width="7" stroke-linecap="round"><path d="M50 48L24 30M50 48L76 30M50 48V66"/><circle cx="50" cy="80" r="7" opacity="0.55"/></g><g fill="currentColor"><circle cx="50" cy="48" r="9.5"/><circle cx="24" cy="30" r="7.5"/><circle cx="76" cy="30" r="7.5"/></g></svg>`))
	IconDevices     = svgIcon(`<rect x="1.8" y="2.8" width="12.4" height="8.4" rx="1.8"/><path d="M5.5 13.5h5M8 11.2v2.3"/>`)
	IconActivity    = svgIcon(`<path d="M1.8 8.5h2.6l1.7-4.4 2.4 7.8 1.9-4.7 1.3 1.3h2.5"/>`)
	IconRules       = svgIcon(`<path d="M2.5 4.2h11M2.5 8h11M2.5 11.8h11"/><circle cx="5.5" cy="4.2" r="1.4" fill="currentColor"/><circle cx="10.5" cy="8" r="1.4" fill="currentColor"/><circle cx="6.5" cy="11.8" r="1.4" fill="currentColor"/>`)
	IconSettings    = svgIcon(`<circle cx="8" cy="8" r="2.2"/><path d="M8 2.2v1.6M8 12.2v1.6M2.2 8h1.6M12.2 8h1.6M3.9 3.9l1.1 1.1M11 11l1.1 1.1M12.1 3.9L11 5M5 11l-1.1 1.1"/>`)
	IconUpload      = svgIcon(`<path d="M8 12.5V3.5M4.5 7L8 3.5 11.5 7"/>`)
	IconDownload    = svgIcon(`<path d="M8 3.5v9M4.5 9L8 12.5 11.5 9"/>`)
	IconGauge       = svgIcon(`<path d="M2.6 11.2a6 6 0 1 1 10.8 0"/><path d="M8 8.6l2.6-2.8"/><circle cx="8" cy="9.2" r="1.1" fill="currentColor"/>`)
	IconCalendar    = svgIcon(`<rect x="2.2" y="3.2" width="11.6" height="10.4" rx="2"/><path d="M5.2 2v2.4M10.8 2v2.4M2.2 6.5h11.6"/>`)
	IconHistory     = svgIcon(`<path d="M3 8a5 5 0 1 0 1.4-3.5L3 6"/><path d="M3 3.2V6h2.8M8 5.4V8l2 1.2"/>`)
	IconTrash       = svgIcon(`<path d="M3 4.5h10M6.2 4.5V3h3.6v1.5M4.5 4.5l.6 8.5h5.8l.6-8.5"/>`)
	IconSave        = svgIcon(`<path d="M3 3.2h8.2l1.8 1.8v7.8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V3.2z"/><path d="M5.2 3.2v3.2h5.2V3.2M5.2 13.8V9.6h5.6v4.2"/>`)
	IconHost        = svgIcon(`<rect x="2.2" y="2.6" width="11.6" height="7.6" rx="1.6"/><path d="M1.5 12.8h13"/>`)
	IconGateway     = svgIcon(`<rect x="2" y="9" width="12" height="4.2" rx="1.4"/><path d="M5 9V5.8M11 9V4.5M8 9V6.8"/><circle cx="4.8" cy="11.1" r="0.6" fill="currentColor"/><circle cx="7.4" cy="11.1" r="0.6" fill="currentColor"/>`)
	IconAlert       = svgIcon(`<path d="M8 2.4L14 13H2L8 2.4z"/><path d="M8 6.4v3.1M8 11.2h.01"/>`)
	IconChevronDown = svgIcon(`<path d="M4.2 6.2L8 10l3.8-3.8"/>`)
	IconNetwork     = svgIcon(`<circle cx="8" cy="8" r="5.6"/><path d="M2.6 8h10.8M8 2.4a8.2 8.2 0 0 1 0 11.2M8 2.4a8.2 8.2 0 0 0 0 11.2"/>`)
)
