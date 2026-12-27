package hub

import (
	"fmt"
	"os"
	"strings"
)

func rssMB() float64 {
	data, err := os.ReadFile("/proc/self/statm")
	var size, rss int64
	if err == nil {
		if _, err = fmt.Sscan(string(data), &size, &rss); err == nil {
			return float64(rss*int64(os.Getpagesize())) / mb
		}
	}
	return heapMB()
}
func hostMemory() (float64, float64) {
	data, _ := os.ReadFile("/proc/meminfo")
	var total, available float64
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fmt.Sscanf(line, "MemTotal: %f", &total)
		}
		if strings.HasPrefix(line, "MemAvailable:") {
			fmt.Sscanf(line, "MemAvailable: %f", &available)
		}
	}
	return total / 1024, (total - available) / 1024
}
