package hub

import "golang.org/x/sys/unix"

func rssMB() float64 {
	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) == nil {
		return float64(usage.Maxrss) / mb
	}
	return heapMB()
}
func hostMemory() (float64, float64) {
	total, _ := unix.SysctlUint64("hw.memsize")
	free, err := unix.SysctlUint32("vm.page_free_count")
	if err != nil {
		return float64(total) / mb, 0
	}
	return float64(total) / mb, (float64(total) - float64(free)*float64(unix.Getpagesize())) / mb
}
