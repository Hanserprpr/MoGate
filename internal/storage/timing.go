package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"math/bits"
	"time"

	"mogate/internal/model"
)

// Keep the old traffic tables readable for rolling upgrades and rollback.
// Timing follows the lifecycle of the corresponding traffic row, even when
// the process pruning traffic is an older version.
const timingSchema = `
CREATE TABLE IF NOT EXISTS request_timing (
 node_id TEXT NOT NULL, minute INTEGER NOT NULL, site_id TEXT NOT NULL, data BLOB NOT NULL,
 PRIMARY KEY (node_id, minute, site_id)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS timing_local_prune AFTER DELETE ON metric_buckets
BEGIN DELETE FROM request_timing WHERE node_id='' AND minute=OLD.minute AND site_id=OLD.site_id; END;
CREATE TRIGGER IF NOT EXISTS timing_remote_prune AFTER DELETE ON fleet_traffic
BEGIN DELETE FROM request_timing WHERE node_id=OLD.node_id AND minute=OLD.minute AND site_id=OLD.site_id; END;`

// 16 bins per octave, exact at microsecond resolution below 32 us.
// Report the bin upper bound, never the average of node percentiles.
func timingBin(d time.Duration) uint16 {
	us := uint64((max(d, 1) - 1) / time.Microsecond)
	shift := max(0, bits.Len64(us)-5)
	return uint16(shift*16 + int(us>>shift))
}
func binMS(b uint16) float64 {
	shift := max(0, int(b)/16-1)
	return float64((int64(b)-int64(shift*16)+1)<<shift) / 1000
}

func addSample(b *model.TimingBucket, t model.RequestTiming) {
	switch t.Status {
	case 499:
		b.ClientClosed++
	case 504:
		b.GatewayTimeout++
	}
	switch t.Kind {
	case "websocket":
		b.WebSocket++
	case "sse":
		b.SSE++
	case "long_poll":
		b.LongPoll++
	default:
		b.Normal++
		b.NormalNS += int64(t.Total)
		if t.WAFMeasured {
			b.WAFSamples++
			b.WAFNS += int64(t.WAF)
		}
		if t.OriginMeasured {
			b.OriginSamples++
			b.OriginNS += int64(t.Origin)
		}
		if b.Histogram == nil {
			b.Histogram = make(map[uint16]int64)
		}
		b.Histogram[timingBin(t.Total)]++
		return
	}
	b.LongNS += int64(t.Total)
}

func mergeHistogram(dst *map[uint16]int64, src map[uint16]int64) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[uint16]int64, len(src))
	}
	for bin, n := range src {
		(*dst)[bin] += n
	}
}

func mergeTiming(dst, src *model.TimingBucket) {
	dst.Normal += src.Normal
	dst.NormalNS += src.NormalNS
	dst.WAFSamples += src.WAFSamples
	dst.WAFNS += src.WAFNS
	dst.OriginSamples += src.OriginSamples
	dst.OriginNS += src.OriginNS
	dst.WebSocket += src.WebSocket
	dst.SSE += src.SSE
	dst.LongPoll += src.LongPoll
	dst.LongNS += src.LongNS
	dst.ClientClosed += src.ClientClosed
	dst.GatewayTimeout += src.GatewayTimeout
	mergeHistogram(&dst.Histogram, src.Histogram)
	dst.AIObserved += src.AIObserved
	for key, n := range src.AI {
		addAI(dst, key, n)
	}
}

func validTiming(b model.FleetTrafficBucket) bool {
	t := b.Timing
	if t == nil {
		return true
	}
	for _, n := range []int64{t.Normal, t.WAFSamples, t.OriginSamples, t.WebSocket, t.SSE, t.LongPoll, t.ClientClosed, t.GatewayTimeout} {
		if n < 0 || n > b.Requests {
			return false
		}
	}
	long := t.WebSocket + t.SSE + t.LongPoll
	measured := t.Normal + long
	if !validAI(t, measured, b.Blocked) || measured == 0 || measured > b.Requests || t.ClientClosed+t.GatewayTimeout > measured || t.WAFSamples > t.Normal || t.OriginSamples > t.Normal {
		return false
	}
	if t.NormalNS < 0 || t.LongNS < 0 || t.NormalNS > b.LatencyNS || t.LongNS > b.LatencyNS-t.NormalNS ||
		t.WAFNS < 0 || t.WAFNS > t.NormalNS || t.OriginNS < 0 || t.OriginNS > t.NormalNS ||
		(t.Normal == 0 && t.NormalNS != 0) || (long == 0 && t.LongNS != 0) ||
		(t.WAFSamples == 0 && t.WAFNS != 0) || (t.OriginSamples == 0 && t.OriginNS != 0) {
		return false
	}
	remaining := t.Normal
	for k, n := range t.Histogram {
		if k > timingBin(time.Duration(t.NormalNS)) || n <= 0 || n > remaining {
			return false
		}
		remaining -= n
	}
	return remaining == 0
}

func writeTiming(tx *sql.Tx, node string, k minute, t *model.TimingBucket) error {
	// Local writer batches are deltas. Merge into a fresh object to leave
	// the original delta untouched in case another statement fails on commit.
	if node == "" {
		var data []byte
		err := tx.QueryRow("SELECT data FROM request_timing WHERE node_id='' AND minute=? AND site_id=?", k.start, k.site).Scan(&data)
		if err == nil {
			var prior model.TimingBucket
			if err = json.Unmarshal(data, &prior); err != nil {
				return err
			}
			mergeTiming(&prior, t)
			t = &prior
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO request_timing(node_id,minute,site_id,data) VALUES(?,?,?,?)
 ON CONFLICT(node_id,minute,site_id) DO UPDATE SET data=excluded.data`, node, k.start, k.site, raw)
	return err
}

type timingTotals struct {
	model.TimingSummary
	bins                              map[uint16]int64
	normalNS, wafNS, originNS, longNS float64
}

func (s *timingTotals) add(b *model.TimingBucket) {
	s.Normal += b.Normal
	s.normalNS += float64(b.NormalNS)
	s.WAFSamples += b.WAFSamples
	s.wafNS += float64(b.WAFNS)
	s.OriginSamples += b.OriginSamples
	s.originNS += float64(b.OriginNS)
	s.WebSocket += b.WebSocket
	s.SSE += b.SSE
	s.LongPoll += b.LongPoll
	s.longNS += float64(b.LongNS)
	s.ClientClosed += b.ClientClosed
	s.GatewayTimeout += b.GatewayTimeout
	mergeHistogram(&s.bins, b.Histogram)
}
func (s *timingTotals) summary() *model.TimingSummary {
	long := s.WebSocket + s.SSE + s.LongPoll
	if s.Normal+long == 0 {
		return nil
	}
	out := s.TimingSummary
	avg := func(total float64, n int64) float64 { return total / float64(max(n, 1)) / 1e6 }
	out.AvgMS = avg(s.normalNS, s.Normal)
	out.WAFMS = avg(s.wafNS, s.WAFSamples)
	out.OriginMS = avg(s.originNS, s.OriginSamples)
	out.AvgLongMS = avg(s.longNS, long)
	if s.Normal > 0 {
		percentile := func(p int64) float64 {
			rank := (s.Normal*p + 99) / 100
			for i := uint16(0); i <= timingBin(1<<63-1); i++ {
				rank -= s.bins[i]
				if rank <= 0 {
					return binMS(i)
				}
			}
			return 0
		}
		out.P50MS, out.P95MS, out.P99MS = percentile(50), percentile(95), percentile(99)
	}
	return &out
}
