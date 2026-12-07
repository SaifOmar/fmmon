package main

import (
	_ "embed"
	"fmt"
	"log"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/saif/spoofer/desktop"
	"github.com/saif/spoofer/engine"
)

//go:embed build/trayicon.png
var trayIcon []byte

func main() {
	eng := &engine.Engine{}
	var startupErr string
	var app *desktop.App

	granted, grantErr := engine.EnsureNetRawCap()
	if granted {
		go func() {
			defer func() {
				if r := recover(); r != nil {
					msg := fmt.Sprintf("engine failed: %v", r)
					log.Printf("%s", msg)
					if app != nil && app.Window != nil {
						app.Window.Update(func() { app.StartupErr = msg })
					}
				}
			}()
			eng.Setup()
			go eng.Start()
		}()
	} else {
		startupErr = grantErr
	}

	app = desktop.New(eng, startupErr)

	mygo.App.WhenReady(func() {
		app.Window = mygo.NewWindow(mygo.WindowOptions{
			Title:           "fmmon",
			Width:           1180,
			Height:          760,
			MinWidth:        980,
			MinHeight:       640,
			StateKey:        "main",
			Vibrancy:        mygo.VibrancySidebar,
			BackgroundColor: "light-dark(#f2f3f6, #141518)",
			Content:         ui.View(app.View),
		})

		quitting := false
		mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) {
			quitting = true
		})

		app.Window.OnClose(func(e *mygo.CloseEvent) {
			if quitting {
				return
			}
			e.PreventDefault()
			app.Window.Hide()
		})

		app.Window.OnMinimize(func() {
			if quitting {
				return
			}
			app.Window.Hide()
		})

		setupTray(app)
		app.Start()
	})

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
	eng.Shutdown()
}

func setupTray(app *desktop.App) {
	tray, err := mygo.NewTray(mygo.TrayOptions{
		ID:      "fmmon",
		Icon:    trayIcon,
		ToolTip: "fmmon",
		Menu: mygo.NewMenu([]*mygo.MenuItem{
			{Label: "Show fmmon", Click: func(*mygo.MenuItem, *mygo.Window) { showWindow(app.Window) }},
			mygo.Separator(),
			{Label: "Quit fmmon", Click: func(*mygo.MenuItem, *mygo.Window) { mygo.App.Quit() }},
		}),
	})
	if err != nil {
		log.Printf("tray unavailable: %v", err)
		return
	}
	tray.OnClick(func() {
		if app.Window.IsVisible() {
			app.Window.Hide()
			return
		}
		showWindow(app.Window)
	})
}

func showWindow(w *mygo.Window) {
	w.Restore()
	w.Show()
	w.Focus()
}
