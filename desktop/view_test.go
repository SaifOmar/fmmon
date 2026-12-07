package desktop

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/egoist/mygo/ui"
	"github.com/saif/spoofer/desktop/viewmodel"
)

func sampleApp() *App {
	a := New(nil, "")
	a.Iface = "enp5s0"
	a.IPFwd = true
	a.IfaceFwd = true
	a.Sent = "2.5 GB"
	a.Received = "13.5 GB"
	a.Consumption = "18.5 GB"
	a.Days = []string{"2026-11-24", "2026-11-23", "2026-11-22"}
	a.Devices = []viewmodel.Device{
		{
			Name: "saif", IP: "192.168.1.73", MAC: "c4:65:16:9c:a1:4b",
			Role: "host", Reachable: true, UpRate: "12.4 kB/s", DownRate: "48.2 kB/s",
			TotalUp: "2.0 GB", TotalDown: "4.2 GB", State: []string{"reachable"},
		},
		{
			Name: "HUAWEI TECHNOLOGIES CO.,LTD", IP: "192.168.1.1", MAC: "14:89:cb:70:de:f9",
			Vendor: "HUAWEI TECHNOLOGIES CO.,LTD", Role: "gateway", Reachable: true,
			UpRate: "1.2 kB/s", DownRate: "3.4 kB/s", TotalUp: "445 kB", TotalDown: "1.5 MB",
			State: []string{"reachable"},
		},
		{
			Name: "Saif's Iphone", IP: "192.168.1.212", MAC: "e2:f7:c4:70:c0:9b",
			Vendor: "Apple, Inc.", Reachable: true, UpRate: "145 kB/s", DownRate: "2.4 MB/s",
			DownLimit: "5.0 MB/s", DownLimitKB: 5000, TotalUp: "82 MB", TotalDown: "1.1 GB",
			State: []string{"reachable"},
		},
		{
			Name: "Mum's Recv", IP: "192.168.1.31", MAC: "2c:16:bd:a0:dd:48",
			Vendor: "IEEE Registration Authority", Reachable: true, UpRate: "7.6 kB/s", DownRate: "462 kB/s",
			TotalUp: "16 MB", TotalDown: "1.6 GB", State: []string{"reachable"},
		},
		{
			Name: "Living Room TV", IP: "192.168.1.165", MAC: "20:3d:bd:4a:55:28",
			Vendor: "LG Innotek", Reachable: true, Blocked: true, UpRate: "0.0 kB/s", DownRate: "0.0 kB/s",
			TotalUp: "1.9 MB", TotalDown: "2.8 MB", State: []string{"blocked"},
		},
		{
			Name: "Dad's Samsung", IP: "192.168.1.141", MAC: "6c:c7:ec:21:8c:3a",
			Vendor: "Samsung Electronics", Reachable: false, UpRate: "0.0 kB/s", DownRate: "0.0 kB/s",
			TotalUp: "2.2 MB", TotalDown: "9.5 MB", State: []string{"unreachable"},
		},
	}
	return a
}

func savePNG(t *testing.T, dir, name string, tt *ui.Tester) {
	t.Helper()
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, tt.Image()); err != nil {
		t.Fatal(err)
	}
}

func TestViewDarkAndLight(t *testing.T) {
	dir := os.Getenv("RENDER_PREVIEW_DIR")

	for _, tc := range []struct {
		name string
		dark bool
	}{
		{"dark", true},
		{"light", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := sampleApp()
			tt := ui.NewTesterWith(a.View, 1180, 760, ui.TesterOptions{Dark: tc.dark})
			if !tt.HasText("fmmon") || !tt.HasText("Saif's Iphone") || !tt.HasText("Save") {
				t.Fatalf("missing expected UI texts: %v", tt.Texts())
			}
			savePNG(t, dir, tc.name+"-devices.png", tt)

			tt.Scroll(600, 400, 0, 240)
			savePNG(t, dir, tc.name+"-scrolled.png", tt)

			if err := tt.Click("Activity"); err != nil {
				t.Fatalf("click Activity: %v", err)
			}
			if !tt.HasText("Traffic timelines and per-session history views will live here.") {
				t.Fatalf("expected Activity placeholder")
			}
			savePNG(t, dir, tc.name+"-activity.png", tt)
		})
	}
}
