//go:build !linux && !darwin

package hub

func cpuTime() float64               { return 0 }
func rssMB() float64                 { return heapMB() }
func hostMemory() (float64, float64) { return 0, 0 }
