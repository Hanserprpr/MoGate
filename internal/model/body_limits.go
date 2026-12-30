package model

import "fmt"

// BodyBytes keeps the exact byte count even at a one-byte overflow.
func BodyBytes(n int64) string {
	switch {
	case n < 0:
		return "未知"
	case n > 0 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB（%d 字节）", n>>20, n)
	case n > 0 && n%1024 == 0:
		return fmt.Sprintf("%d KiB（%d 字节）", n>>10, n)
	case n >= 1<<20:
		return fmt.Sprintf("%d 字节（约 %.2f MiB）", n, float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d 字节", n)
	}
}

// BodySizeEvidence describes a rejection before a complete read. The
// overflow probe supplies a lower bound, not the final length of a stream.
func BodySizeEvidence(declared, read int64) string {
	if read > 0 {
		return "已读取至少 " + BodyBytes(read)
	}
	return "Content-Length 声明 " + BodyBytes(declared)
}

func BodyLimitMessage(reason string, declared, read, limit int64) string {
	return reason + " · " + BodySizeEvidence(declared, read) + " · 上限 " + BodyBytes(limit)
}
