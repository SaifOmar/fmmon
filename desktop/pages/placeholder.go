package pages

import (
	"github.com/egoist/mygo/ui"
	"github.com/saif/spoofer/desktop/design"
)

func Placeholder(c *ui.Context, p design.Palette, icon *ui.SVG, title, body string) {
	t := c.Theme()
	ui.Column(c).FillWidth().Padding(80, 24).AlignItems(ui.Center).Justify(ui.Center).Children(func() {
		ui.Column(c).MaxWidth(420).Padding(28, 32).Gap(10).Radius(20).AlignItems(ui.Center).
			Background(p.Surface).Border(1, p.Border).Shadow(0, 2, 12, 0, p.Shadow).Children(func() {
			if icon != nil {
				ui.Row(c).Size(44, 44).Radius(13).Background(p.AccentTint).
					AlignItems(ui.Center).Justify(ui.Center).Children(func() {
					ui.Icon(c, icon).Size(20, 20).TextColor(p.Accent)
				})
			}
			ui.Text(c, title).FontSize(t.FontSize + 5).FontWeight(700).TextColor(p.Text)
			ui.Text(c, body).FontSize(t.FontSize - 1).TextColor(p.TextMuted).TextAlign(ui.Center)
		})
	})
}
