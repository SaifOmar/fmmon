package viewmodel

import (
	"fmt"
	"math"
)

func KbitToKB(kbitPerSecond float64) float64 {
	return kbitPerSecond / 8
}

func DisplayedValue(value float64) float64 {
	if value < 10 {
		return math.Round(value*10) / 10
	}
	return math.Round(value)
}

func FormatScaled(value float64, unit string) string {
	if value < 10 {
		return fmt.Sprintf("%.1f %s", value, unit)
	}
	return fmt.Sprintf("%.0f %s", value, unit)
}

func FormatRate(bytesPerSecond float64) string {
	if bytesPerSecond < 0 {
		bytesPerSecond = 0
	}
	units := [...]string{"kB/s", "MB/s", "GB/s"}
	unit, scale := 0, 1000.0
	value := bytesPerSecond / scale
	for unit < len(units)-1 && DisplayedValue(value) >= 1000 {
		unit++
		scale *= 1000
		value = bytesPerSecond / scale
	}
	return FormatScaled(value, units[unit])
}

func FormatLimit(kbitPerSecond float64) string {
	if kbitPerSecond <= 0 {
		return ""
	}
	units := [...]string{"kB/s", "MB/s", "GB/s"}
	unit := 0
	value := KbitToKB(kbitPerSecond)
	for unit < len(units)-1 && DisplayedValue(value) >= 1000 {
		unit++
		value /= 1000
	}
	return FormatScaled(value, units[unit])
}

func FormatBytes(total int64) string {
	if total < 0 {
		total = 0
	}
	units := [...]string{"kB", "MB", "GB", "TB"}
	unit, scale := 0, 1000.0
	value := float64(total) / scale
	for unit < len(units)-1 && DisplayedValue(value) >= 1000 {
		unit++
		scale *= 1000
		value = float64(total) / scale
	}
	return FormatScaled(value, units[unit])
}

var byteUnits = map[string]float64{"kB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}

func ParseBytes(formatted string) float64 {
	if formatted == "" {
		return 0
	}
	var value float64
	var unit string
	_, err := fmt.Sscanf(formatted, "%f %s", &value, &unit)
	if err != nil {
		return 0
	}
	return value * byteUnits[unit]
}

func FormatConsumption(sent, received string) string {
	s := ParseBytes(sent)
	r := ParseBytes(received)
	if s == 0 && r == 0 {
		return ""
	}
	return FormatBytes(int64(s*2 + r))
}
