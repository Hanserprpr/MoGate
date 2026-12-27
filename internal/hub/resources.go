package hub

import "runtime"

const mb = 1024 * 1024

func heapMB() float64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.Sys-m.HeapReleased) / mb
}
