package engine

import (
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *DatabaseStore {
	t.Helper()
	st := &DatabaseStore{}
	if err := st.init(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("init store: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := st.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return st
}

func testDevice(name, ip, mac string, sent, recv int64) Device {
	hw, _ := net.ParseMAC(mac)
	return Device{
		Name:          name,
		Vendor:        name,
		IP:            net.ParseIP(ip).To4(),
		MAC:           []byte(hw),
		Reachable:     true,
		BytesSent:     sent,
		BytesReceived: recv,
	}
}

func TestSaveDayMultiSessionSameDay(t *testing.T) {
	st := openTestStore(t)
	mac := "aa:bb:cc:dd:ee:01"

	startTime = time.Date(2026, 11, 22, 1, 0, 0, 0, time.UTC)
	d1 := testDevice("Phone", "192.168.1.10", mac, 2000, 15000)
	if err := st.saveDay([]Device{d1}, 2000, 15000, "2026-11-22", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}

	d1.BytesSent, d1.BytesReceived = 2500, 16000
	if err := st.saveDay([]Device{d1}, 2500, 16000, "2026-11-22", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}

	startTime = time.Date(2026, 11, 22, 21, 0, 0, 0, time.UTC)
	d2 := testDevice("Phone", "192.168.1.10", mac, 400, 5000)
	if err := st.saveDay([]Device{d2}, 400, 5000, "2026-11-22", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}

	startTime = time.Date(2026, 11, 22, 22, 30, 0, 0, time.UTC)
	d3 := testDevice("Phone", "192.168.1.10", mac, 3000, 20000)
	if err := st.saveDay([]Device{d3}, 3000, 20000, "2026-11-22", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}

	snap, ok := st.day("2026-11-22")
	if !ok {
		t.Fatal("missing day snapshot")
	}
	wantUp := int64(2500 + 400 + 3000)
	wantDown := int64(16000 + 5000 + 20000)
	if snap.TotalUp != wantUp || snap.TotalDown != wantDown {
		t.Fatalf("totals = (%d, %d), want (%d, %d)", snap.TotalUp, snap.TotalDown, wantUp, wantDown)
	}
	if len(snap.Devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(snap.Devices))
	}
	if snap.Devices[0].BytesSent != wantUp || snap.Devices[0].BytesRecv != wantDown {
		t.Fatalf("device bytes = (%d, %d), want (%d, %d)", snap.Devices[0].BytesSent, snap.Devices[0].BytesRecv, wantUp, wantDown)
	}
}

func TestSaveDayNewDayFreshSessionDoesNotSubtractPrevDay(t *testing.T) {
	st := openTestStore(t)
	mac := "aa:bb:cc:dd:ee:02"

	startTime = time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	d1 := testDevice("Laptop", "192.168.1.20", mac, 1400, 39000)
	if err := st.saveDay([]Device{d1}, 1400, 39000, "2026-11-15", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}

	startTime = time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	d2 := testDevice("Laptop", "192.168.1.20", mac, 1300, 9000)
	if err := st.saveDay([]Device{d2}, 1300, 9000, "2026-11-16", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}

	snap, ok := st.day("2026-11-16")
	if !ok {
		t.Fatal("missing day snapshot")
	}
	if snap.TotalUp != 1300 || snap.TotalDown != 9000 {
		t.Fatalf("day 16 totals = (%d, %d), want (1300, 9000)", snap.TotalUp, snap.TotalDown)
	}
	if snap.Devices[0].BytesSent != 1300 || snap.Devices[0].BytesRecv != 9000 {
		t.Fatalf("day 16 device = (%d, %d), want (1300, 9000)", snap.Devices[0].BytesSent, snap.Devices[0].BytesRecv)
	}
}

func TestSaveDayMidnightRolloverSameSession(t *testing.T) {
	st := openTestStore(t)
	mac := "aa:bb:cc:dd:ee:03"

	startTime = time.Date(2026, 11, 23, 15, 0, 0, 0, time.UTC)
	d := testDevice("Desktop", "192.168.1.30", mac, 1000, 8000)
	if err := st.saveDay([]Device{d}, 1000, 8000, "2026-11-23", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}
	if err := st.saveDay([]Device{d}, 1000, 8000, "2026-11-24", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}

	d.BytesSent, d.BytesReceived = 1600, 12500
	if err := st.saveDay([]Device{d}, 1600, 12500, "2026-11-24", "192.168.1.2", "192.168.1.1"); err != nil {
		t.Fatal(err)
	}

	day1, _ := st.day("2026-11-23")
	day2, _ := st.day("2026-11-24")
	if day1.TotalUp != 1000 || day1.TotalDown != 8000 {
		t.Fatalf("day1 = (%d, %d), want (1000, 8000)", day1.TotalUp, day1.TotalDown)
	}
	if day2.TotalUp != 600 || day2.TotalDown != 4500 {
		t.Fatalf("day2 = (%d, %d), want (600, 4500)", day2.TotalUp, day2.TotalDown)
	}
	if day2.Devices[0].BytesSent != 600 || day2.Devices[0].BytesRecv != 4500 {
		t.Fatalf("day2 device = (%d, %d), want (600, 4500)", day2.Devices[0].BytesSent, day2.Devices[0].BytesRecv)
	}
}

func TestSaveDayCounterResetWithinSameSession(t *testing.T) {
	st := openTestStore(t)
	mac := "aa:bb:cc:dd:ee:04"

	startTime = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)
	d := testDevice("TV", "192.168.1.40", mac, 5000, 20000)
	if err := st.saveDay([]Device{d}, 5000, 20000, "2026-11-24", "", ""); err != nil {
		t.Fatal(err)
	}

	d.BytesSent, d.BytesReceived = 700, 3000
	if err := st.saveDay([]Device{d}, 700, 3000, "2026-11-24", "", ""); err != nil {
		t.Fatal(err)
	}

	snap, _ := st.day("2026-11-24")
	if snap.TotalUp != 5700 || snap.TotalDown != 23000 {
		t.Fatalf("totals after reset = (%d, %d), want (5700, 23000)", snap.TotalUp, snap.TotalDown)
	}
	if snap.Devices[0].BytesSent != 5700 || snap.Devices[0].BytesRecv != 23000 {
		t.Fatalf("device after reset = (%d, %d), want (5700, 23000)", snap.Devices[0].BytesSent, snap.Devices[0].BytesRecv)
	}
}

func TestSaveDayInterleavedSessionsDoNotDoubleCount(t *testing.T) {
	st := openTestStore(t)
	mac := "aa:bb:cc:dd:ee:06"
	sessA := time.Date(2026, 11, 30, 4, 10, 0, 0, time.UTC)
	sessB := time.Date(2026, 12, 1, 21, 14, 0, 0, time.UTC)

	startTime = sessA
	dA := testDevice("Phone", "192.168.1.10", mac, 1000, 10000)
	if err := st.saveDay([]Device{dA}, 1000, 10000, "2026-12-01", "", ""); err != nil {
		t.Fatal(err)
	}

	startTime = sessB
	dB := testDevice("Phone", "192.168.1.10", mac, 500, 5000)
	if err := st.saveDay([]Device{dB}, 500, 5000, "2026-12-01", "", ""); err != nil {
		t.Fatal(err)
	}

	startTime = sessA
	dA.BytesSent, dA.BytesReceived = 1200, 12000
	if err := st.saveDay([]Device{dA}, 1200, 12000, "2026-12-01", "", ""); err != nil {
		t.Fatal(err)
	}

	startTime = sessB
	dB.BytesSent, dB.BytesReceived = 600, 6000
	if err := st.saveDay([]Device{dB}, 600, 6000, "2026-12-01", "", ""); err != nil {
		t.Fatal(err)
	}

	day1, ok := st.day("2026-12-01")
	if !ok {
		t.Fatal("missing day1")
	}
	if day1.TotalUp != 1800 || day1.TotalDown != 18000 {
		t.Fatalf("day1 totals = (%d, %d), want (1800, 18000)", day1.TotalUp, day1.TotalDown)
	}
	if day1.Devices[0].BytesSent != 1800 || day1.Devices[0].BytesRecv != 18000 {
		t.Fatalf("day1 device = (%d, %d), want (1800, 18000)", day1.Devices[0].BytesSent, day1.Devices[0].BytesRecv)
	}

	startTime = sessA
	dA.BytesSent, dA.BytesReceived = 1300, 12500
	if err := st.saveDay([]Device{dA}, 1300, 12500, "2026-12-02", "", ""); err != nil {
		t.Fatal(err)
	}
	startTime = sessB
	dB.BytesSent, dB.BytesReceived = 750, 6500
	if err := st.saveDay([]Device{dB}, 750, 6500, "2026-12-02", "", ""); err != nil {
		t.Fatal(err)
	}

	day2, ok := st.day("2026-12-02")
	if !ok {
		t.Fatal("missing day2")
	}
	if day2.TotalUp != 250 || day2.TotalDown != 1000 {
		t.Fatalf("day2 totals = (%d, %d), want (250, 1000)", day2.TotalUp, day2.TotalDown)
	}
	if day2.Devices[0].BytesSent != 250 || day2.Devices[0].BytesRecv != 1000 {
		t.Fatalf("day2 device = (%d, %d), want (250, 1000)", day2.Devices[0].BytesSent, day2.Devices[0].BytesRecv)
	}
}

func TestWriteSessionUpsertsAndWritePreservesMetadata(t *testing.T) {
	st := openTestStore(t)
	started := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)

	st.writeSession(100, 200, started)
	st.writeSession(500, 900, started)

	var sessions []Session
	if err := st.DB.Find(&sessions).Error; err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions count = %d, want 1", len(sessions))
	}
	if sessions[0].TotalUp != 500 || sessions[0].TotalDown != 900 {
		t.Fatalf("session totals = (%d, %d), want (500, 900)", sessions[0].TotalUp, sessions[0].TotalDown)
	}

	d := testDevice("My Phone", "192.168.1.50", "aa:bb:cc:dd:ee:05", 100, 200)
	if err := st.write(&d); err != nil {
		t.Fatal(err)
	}
	var first DeviceSnapShot
	st.DB.First(&first)
	if first.CreatedAt.IsZero() {
		t.Fatal("expected non-zero CreatedAt")
	}

	d.Name = ""
	d.Vendor = ""
	d.BytesSent = 300
	if err := st.writeAll([]Device{d}); err != nil {
		t.Fatal(err)
	}
	var updated DeviceSnapShot
	st.DB.First(&updated)
	if !updated.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("CreatedAt changed: %v -> %v", first.CreatedAt, updated.CreatedAt)
	}
	if updated.Name != "My Phone" || updated.Vendor != "My Phone" {
		t.Fatalf("metadata clobbered: name=%q vendor=%q", updated.Name, updated.Vendor)
	}
	found := st.find(updated.ID)
	if found == nil || found.Name != "My Phone" || found.BytesSent != 300 {
		t.Fatalf("find returned unexpected device: %+v", found)
	}
}

func TestEngineLoadPrevClearAndRename(t *testing.T) {
	st := openTestStore(t)
	today := time.Now().Format("2006-01-02")

	mac1 := "aa:bb:cc:dd:ee:11"
	mac2 := "aa:bb:cc:dd:ee:22"
	prevDev := testDevice("OldPhone", "192.168.1.11", mac1, 2000, 10000)
	if err := st.write(&prevDev); err != nil {
		t.Fatal(err)
	}
	startTime = time.Now().Add(-2 * time.Hour)
	if err := st.saveDay([]Device{prevDev}, 2000, 10000, today, "", ""); err != nil {
		t.Fatal(err)
	}

	startTime = time.Now().Add(-1 * time.Hour)
	d1 := testDevice("OldPhone", "192.168.1.11", mac1, 300, 1500)
	d2 := testDevice("NewTablet", "192.168.1.22", mac2, 100, 400)
	totalSent := int64(400)
	totalRecv := int64(1900)
	eng := &Engine{
		Devices: Devices{
			Devices: DeviceMap{
				createDeviceHash("", mac1): &d1,
				createDeviceHash("", mac2): &d2,
			},
			TotalSent:     &totalSent,
			TotalRecieved: &totalRecv,
			mu:            &sync.RWMutex{},
		},
		Stores: map[StoreTypes]Store{DBSTORE: st},
		day:    today,
	}
	eng.loaded = eng.loadFromStore()

	eng.LoadPrevSession()
	if len(eng.Devices.Devices) != 2 {
		t.Fatalf("devices after LoadPrevSession = %d, want 2", len(eng.Devices.Devices))
	}
	if err := eng.SaveCurrent(); err != nil {
		t.Fatal(err)
	}
	snap, ok := st.day(today)
	if !ok {
		t.Fatal("missing today snapshot")
	}
	if snap.TotalUp != 2400 || snap.TotalDown != 11900 {
		t.Fatalf("after LoadPrev+Save totals = (%d, %d), want (2400, 11900)", snap.TotalUp, snap.TotalDown)
	}

	if err := eng.Clear(); err != nil {
		t.Fatal(err)
	}
	*eng.Devices.TotalSent = 5000
	*eng.Devices.TotalRecieved = 20000
	if err := eng.SaveCurrent(); err != nil {
		t.Fatal(err)
	}
	snap, _ = st.day(today)
	if snap.TotalUp != 7400 || snap.TotalDown != 31900 {
		t.Fatalf("after Clear+Save totals = (%d, %d), want (7400, 31900)", snap.TotalUp, snap.TotalDown)
	}

	missing, _ := net.ParseMAC("aa:bb:cc:dd:ee:99")
	eng.ChangeDeviceName(missing, "Ghost")
	eng.Devices.mu.Lock()
	eng.Devices.mu.Unlock()
}
