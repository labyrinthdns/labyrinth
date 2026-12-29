//go:build linux

package web

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func readSystemTotalMemoryBytes() uint64 {
	var info unix.Sysinfo_t
	_ = unix.Sysinfo(&info) // stays zero on error
	return info.Totalram * uint64(info.Unit)
}

func readSystemFreeMemoryBytes() uint64 {
	var info unix.Sysinfo_t
	_ = unix.Sysinfo(&info) // stays zero on error
	return info.Freeram * uint64(info.Unit)
}

func readSystemLoadAverages() (one float64, five float64, fifteen float64) {
	var info unix.Sysinfo_t
	_ = unix.Sysinfo(&info) // stays zero on error

	// Linux sysinfo stores load averages as fixed-point values where
	// 1.0 is represented as 65536.
	const fixedPointScale = 65536.0
	return float64(info.Loads[0]) / fixedPointScale,
		float64(info.Loads[1]) / fixedPointScale,
		float64(info.Loads[2]) / fixedPointScale
}

func readDiskUsageBytes(path string) (total uint64, free uint64, targetPath string, err error) {
	targetPath = path
	if targetPath == "" {
		targetPath = "/"
	}
	targetPath = filepath.Clean(targetPath)

	var stat unix.Statfs_t
	if err = unix.Statfs(targetPath, &stat); err != nil {
		return 0, 0, targetPath, err
	}

	total = stat.Blocks * uint64(stat.Bsize)
	free = stat.Bavail * uint64(stat.Bsize)
	return total, free, targetPath, nil
}

func readNetworkIOCounters() (rxBytes uint64, txBytes uint64, rxPackets uint64, txPackets uint64) {
	data, _ := os.ReadFile("/proc/net/dev") // no counters without it
	return parseNetDev(string(data))
}

// parseNetDev sums the counters of every interface but lo. Lines that are not
// "iface: 16 numbers", which includes the two header lines, are skipped.
func parseNetDev(data string) (rxBytes uint64, txBytes uint64, rxPackets uint64, txPackets uint64) {
	for _, line := range strings.Split(data, "\n") {
		iface, counters, _ := strings.Cut(line, ":")
		fields := strings.Fields(counters)
		// rx bytes, packets ... then tx bytes, packets ...
		if strings.TrimSpace(iface) == "lo" || len(fields) < 10 {
			continue
		}

		rxB, err1 := strconv.ParseUint(fields[0], 10, 64)
		rxP, err2 := strconv.ParseUint(fields[1], 10, 64)
		txB, err3 := strconv.ParseUint(fields[8], 10, 64)
		txP, err4 := strconv.ParseUint(fields[9], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}

		rxBytes += rxB
		rxPackets += rxP
		txBytes += txB
		txPackets += txP
	}
	return rxBytes, txBytes, rxPackets, txPackets
}
