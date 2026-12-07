package engine

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

type Store interface {
	init(path string) error
	write(d *Device) error
	writeAll(devices []Device) error
	loadAll() []*Device
	writeSession(totalUp, totalDown int64, startTime time.Time)
	find(string) *Device
	saveDay(devices []Device, up, down int64, day, hostIP, gwIP string) error
	days() []string
	day(day string) (DaySnapshot, bool)
}

type FileStore struct {
	key string

	totalDown int64
	totalUp   int64
}

func (f *FileStore) init(path string) error {
	return nil
}
func (f *FileStore) find(path string) *Device {
	return nil
}

func (f *FileStore) write(d *Device) error {
	return nil
}
func (f *FileStore) writeAll(devices []Device) error {
	return nil
}
func (f *FileStore) loadAll() []*Device {
	return nil
}

func (f *FileStore) writeSession(totalUp, totalDown int64, startTime time.Time) {}

func (f *FileStore) saveDay([]Device, int64, int64, string, string, string) error { return nil }
func (f *FileStore) days() []string                                               { return nil }
func (f *FileStore) day(string) (DaySnapshot, bool)                               { return DaySnapshot{}, false }

type DatabaseStore struct {
	DB *gorm.DB
	mu sync.Mutex
}

func currentSessionKey() string {
	if startTime.IsZero() {
		return ""
	}
	return startTime.UTC().Format(time.RFC3339Nano)
}

func saveDeviceSnapshot(tx *gorm.DB, dev Device) error {
	snap := toSnapshot(dev)
	if snap.MAC == "" {
		return nil
	}
	var existing DeviceSnapShot
	res := tx.Select("id", "created_at", "name", "vendor").Where("id = ?", snap.ID).Limit(1).Find(&existing)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected > 0 {
		if !existing.CreatedAt.IsZero() {
			snap.CreatedAt = existing.CreatedAt
		} else {
			snap.CreatedAt = time.Now()
		}
		if snap.Name == "" {
			snap.Name = existing.Name
		}
		if snap.Vendor == "" {
			snap.Vendor = existing.Vendor
		}
	}
	return tx.Save(&snap).Error
}

func (d *DatabaseStore) write(dev *Device) error {
	if d.DB == nil || dev == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return saveDeviceSnapshot(d.DB, *dev)
}

func (d *DatabaseStore) writeAll(devices []Device) error {
	if d.DB == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.DB.Transaction(func(tx *gorm.DB) error {
		for i := range devices {
			if err := saveDeviceSnapshot(tx, devices[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *DatabaseStore) writeSession(totalUp, totalDown int64, startTime time.Time) {
	if d.DB == nil || startTime.IsZero() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now()
	res := d.DB.Model(&Session{}).
		Where("started_at = ?", startTime).
		Updates(map[string]any{
			"ended_at":   now,
			"total_up":   totalUp,
			"total_down": totalDown,
		})
	if res.Error == nil && res.RowsAffected > 0 {
		return
	}
	d.DB.Create(&Session{
		Started_At: startTime,
		Ended_At:   now,
		TotalUp:    totalUp,
		TotalDown:  totalDown,
	})
}

func snapshotSession(s DaySnapshot, sess string) (SessionTotals, bool) {
	if sess == "" {
		return SessionTotals{}, false
	}
	if last, ok := s.Sessions[sess]; ok {
		return last, true
	}
	if s.LastSession == sess {
		return SessionTotals{Up: s.LastTotalUp, Down: s.LastTotalDown}, true
	}
	return SessionTotals{}, false
}

func deviceSession(dd DayDevice, sess string) (SessionTotals, bool) {
	if sess == "" {
		return SessionTotals{}, false
	}
	if last, ok := dd.Sessions[sess]; ok {
		return last, true
	}
	if dd.LastSession == sess {
		return SessionTotals{Up: dd.LastSent, Down: dd.LastRecv}, true
	}
	return SessionTotals{}, false
}

func (d *DatabaseStore) saveDay(devs []Device, up, down int64, day, hostIP, gwIP string) error {
	if d.DB == nil || day == "" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.DB.Transaction(func(tx *gorm.DB) error {
		var snap DaySnapshot
		tx.Where("day = ?", day).Limit(1).Find(&snap)

		var prev DaySnapshot
		tx.Where("day < ?", day).Order("day desc").Limit(1).Find(&prev)
		hasPrev := prev.Day != ""
		sess := currentSessionKey()

		if snap.Day == "" {
			snap = DaySnapshot{Day: day}
		}
		if snap.Sessions == nil {
			snap.Sessions = make(map[string]SessionTotals)
		}
		if snap.LastSession != "" {
			if _, ok := snap.Sessions[snap.LastSession]; !ok {
				snap.Sessions[snap.LastSession] = SessionTotals{Up: snap.LastTotalUp, Down: snap.LastTotalDown}
			}
		}
		snap.SavedAt = time.Now()

		last, sameSession := snapshotSession(snap, sess)
		if !sameSession && hasPrev {
			if prevLast, ok := snapshotSession(prev, sess); ok {
				last, sameSession = prevLast, true
			}
		}
		if up > 0 {
			if sameSession && up >= last.Up {
				snap.TotalUp += up - last.Up
			} else {
				snap.TotalUp += up
			}
		}
		if down > 0 {
			if sameSession && down >= last.Down {
				snap.TotalDown += down - last.Down
			} else {
				snap.TotalDown += down
			}
		}
		if sess != "" {
			snap.Sessions[sess] = SessionTotals{Up: up, Down: down}
		}
		snap.LastTotalUp = up
		snap.LastTotalDown = down
		snap.LastSession = sess

		prevDevices := make(map[string]DayDevice, len(prev.Devices))
		if hasPrev {
			for _, p := range prev.Devices {
				prevDevices[p.MAC] = p
			}
		}

		idx := make(map[string]int, len(snap.Devices))
		for i := range snap.Devices {
			idx[snap.Devices[i].MAC] = i
		}
		for _, dev := range devs {
			if len(dev.MAC) == 0 {
				continue
			}
			mac := net.HardwareAddr(dev.MAC).String()
			if _, ok := idx[mac]; !ok {
				idx[mac] = len(snap.Devices)
				snap.Devices = append(snap.Devices, DayDevice{MAC: mac})
			}
		}

		for _, dev := range devs {
			if len(dev.MAC) == 0 {
				continue
			}
			mac := net.HardwareAddr(dev.MAC).String()
			dd := &snap.Devices[idx[mac]]
			if dd.Sessions == nil {
				dd.Sessions = make(map[string]SessionTotals)
			}
			if dd.LastSession != "" {
				if _, ok := dd.Sessions[dd.LastSession]; !ok {
					dd.Sessions[dd.LastSession] = SessionTotals{Up: dd.LastSent, Down: dd.LastRecv}
				}
			}
			if dev.Name != "" {
				dd.Name = dev.Name
			}
			if ip := dev.IP.String(); ip != "" && ip != "<nil>" {
				dd.IP = ip
			}
			if dev.Vendor != "" {
				dd.Vendor = dev.Vendor
			}
			dd.Role = ""
			if hostIP != "" && dd.IP == hostIP {
				dd.Role = "host"
			} else if gwIP != "" && dd.IP == gwIP {
				dd.Role = "gateway"
			}
			dd.Reachable, dd.Blocked = dev.Reachable, dev.Blocked
			dd.UpRate, dd.DownRate = dev.UpRate, dev.DownRate
			dd.UpLimit, dd.DownLimit = dev.UpRateLimit, dev.DownRateLimit

			devLast, devSameSession := deviceSession(*dd, sess)
			if !devSameSession && hasPrev {
				if p, ok := prevDevices[mac]; ok {
					if prevLast, ok := deviceSession(p, sess); ok {
						devLast, devSameSession = prevLast, true
					}
				}
			}
			if dev.BytesSent > 0 {
				if devSameSession && dev.BytesSent >= devLast.Up {
					dd.BytesSent += dev.BytesSent - devLast.Up
				} else {
					dd.BytesSent += dev.BytesSent
				}
			}
			if dev.BytesReceived > 0 {
				if devSameSession && dev.BytesReceived >= devLast.Down {
					dd.BytesRecv += dev.BytesReceived - devLast.Down
				} else {
					dd.BytesRecv += dev.BytesReceived
				}
			}
			if sess != "" {
				dd.Sessions[sess] = SessionTotals{Up: dev.BytesSent, Down: dev.BytesReceived}
			}
			dd.LastSent = dev.BytesSent
			dd.LastRecv = dev.BytesReceived
			dd.LastSession = sess
		}

		return tx.Save(&snap).Error
	})
}

func (d *DatabaseStore) days() []string {
	if d.DB == nil {
		return nil
	}
	var out []string
	d.DB.Model(&DaySnapshot{}).Order("day desc").Pluck("day", &out)
	return out
}

func (d *DatabaseStore) day(day string) (DaySnapshot, bool) {
	if d.DB == nil {
		return DaySnapshot{}, false
	}
	var snap DaySnapshot
	if d.DB.Where("day = ?", day).First(&snap).Error != nil {
		return snap, false
	}
	return snap, true
}

func (d *DatabaseStore) loadAll() []*Device {
	if d.DB == nil {
		return nil
	}
	var snapshots []DeviceSnapShot

	result := d.DB.Find(&snapshots)
	if result.Error != nil {
		return nil
	}

	devices := make([]*Device, 0, len(snapshots))

	for _, snapshot := range snapshots {
		devices = append(devices, fromSnapshot(snapshot))
	}

	return devices
}

func (d *DatabaseStore) init(path string) error {
	db, err := gorm.Open(sqlite.Open(path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"), &gorm.Config{})
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	d.DB = db
	if err := db.AutoMigrate(&DeviceSnapShot{}, &Session{}, &DaySnapshot{}); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return nil
}

func (d *DatabaseStore) find(key string) *Device {
	if d.DB == nil {
		return nil
	}
	var snap DeviceSnapShot
	res := d.DB.Where("id = ?", key).First(&snap)
	if res.Error != nil {
		return nil
	}
	return fromSnapshot(snap)
}

type Session struct {
	Started_At time.Time `json:"startedAt"`
	Ended_At   time.Time `json:"endedAt"`

	TotalUp   int64
	TotalDown int64
}

type SessionTotals struct {
	Up   int64
	Down int64
}

type DaySnapshot struct {
	Day           string `gorm:"primaryKey"`
	SavedAt       time.Time
	TotalUp       int64
	TotalDown     int64
	LastTotalUp   int64
	LastTotalDown int64
	LastSession   string
	Sessions      map[string]SessionTotals `gorm:"serializer:json"`
	Devices       []DayDevice              `gorm:"serializer:json"`
}

type DayDevice struct {
	Name        string
	IP          string
	MAC         string
	Vendor      string
	Role        string
	Reachable   bool
	Blocked     bool
	BytesSent   int64
	BytesRecv   int64
	LastSent    int64
	LastRecv    int64
	LastSession string
	Sessions    map[string]SessionTotals
	UpRate      float64
	DownRate    float64
	UpLimit     float64
	DownLimit   float64
}

type DeviceSnapShot struct {
	ID        string    `json:"id" gorm:"primaryKey"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`

	Name          string    `json:"name" gorm:"column:name;null"`
	Vendor        string    `json:"vendor" gorm:"column:vendor;null"`
	IP            string    `json:"ip" gorm:"column:ip;not null"`
	MAC           string    `json:"mac" gorm:"column:mac;not null;uniqueIndex"`
	Interface     string    `json:"interface" gorm:"column:interface"`
	Reachable     bool      `json:"reachable" gorm:"column:reachable;not null;default:false"`
	lastMeasure   time.Time `json:"-" gorm:"last_measure"`
	BytesSent     int64     `json:"bytesSent" gorm:"column:bytes_sent;not null;default:0"`
	BytesReceived int64     `json:"bytesReceived" gorm:"column:bytes_received;not null;default:0"`
	prevBytesSent int64     `json:"-" gorm:"prev_bytes_sent"`
	prevBytesRecv int64     `json:"-" gorm:"prev_bytes_recv"`
	UpRate        float64   `json:"upRate" gorm:"column:up_rate;not null;default:0"`
	DownRate      float64   `json:"downRate" gorm:"column:down_rate;not null;default:0"`
	UpRateLimit   float64   `json:"upRateLimit" gorm:"column:up_rate_limit;not null;default:0"`
	DownRateLimit float64   `json:"downRateLimit" gorm:"column:down_rate_limit;not null;default:0"`
	Blocked       bool      `json:"blocked" gorm:"column:blocked;not null;default:false"`
	lastSeen      time.Time `json:"-" gorm:"last_seen"`
	IfaceFriendly string    `json:"ifaceFriendly" gorm:"column:iface_friendly"`
}

func fromSnapshot(d DeviceSnapShot) *Device {
	mac, _ := net.ParseMAC(d.MAC)
	return &Device{
		Name:          d.Name,
		Vendor:        d.Vendor,
		IP:            net.ParseIP(d.IP).To4(),
		MAC:           []byte(mac),
		Interface:     d.Interface,
		Reachable:     d.Reachable,
		lastMeasure:   d.lastMeasure,
		BytesSent:     d.BytesSent,
		BytesReceived: d.BytesReceived,
		prevBytesSent: d.prevBytesSent,
		prevBytesRecv: d.prevBytesRecv,
		UpRate:        d.UpRate,
		DownRate:      d.DownRate,
		UpRateLimit:   d.UpRateLimit,
		DownRateLimit: d.DownRateLimit,
		Blocked:       d.Blocked,
		lastSeen:      d.lastSeen,
		IfaceFriendly: d.IfaceFriendly,
	}
}

func toSnapshot(d Device) DeviceSnapShot {
	strinMac := net.HardwareAddr(d.MAC).String()
	return DeviceSnapShot{
		ID:            createDeviceHash("", strinMac),
		Name:          d.Name,
		Vendor:        d.Vendor,
		IP:            d.IP.String(),
		MAC:           strinMac,
		Interface:     d.Interface,
		Reachable:     d.Reachable,
		lastMeasure:   d.lastMeasure,
		BytesSent:     d.BytesSent,
		BytesReceived: d.BytesReceived,
		prevBytesSent: d.prevBytesSent,
		prevBytesRecv: d.prevBytesRecv,
		UpRate:        d.UpRate,
		DownRate:      d.DownRate,
		UpRateLimit:   d.UpRateLimit,
		DownRateLimit: d.DownRateLimit,
		Blocked:       d.Blocked,
		lastSeen:      d.lastSeen,
		IfaceFriendly: d.IfaceFriendly,
	}
}
