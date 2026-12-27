package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"mogate/internal/model"
)

// Use Redis time and an atomic sliding window to avoid clock drift and races.
// Only a digest of the business key leaves the process.
const countScript = `
local t=redis.call('TIME')
local now=t[1]*1000+math.floor(t[2]/1000)
if redis.call('EXISTS',KEYS[2])==1 then return 0 end
redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now-tonumber(ARGV[1]))
if redis.call('ZCARD',KEYS[1])>=tonumber(ARGV[2]) then
 if tonumber(ARGV[3])>0 then
  redis.call('SET',KEYS[2],'1','PX',ARGV[3])
  redis.call('DEL',KEYS[1])
 end
 return 0
end
redis.call('ZADD',KEYS[1],now,ARGV[4])
redis.call('PEXPIRE',KEYS[1],ARGV[1])
return 1`

func (a *Adapter) Allow(ctx context.Context, r model.CCRule, site, path, value string, fallback bool, local bool) bool {
	if !a.status.Load().Connected {
		return local
	}
	tuple, _ := json.Marshal([]any{r.ID, site, path, r.KeyType, r.KeyName, value, fallback, r.WindowSeconds, r.MaxRequests, r.BanSeconds})
	key := fmt.Sprintf("mogate:cc:{%x}", sha256.Sum256(tuple))
	ctx, cancel := context.WithTimeout(ctx, 75*time.Millisecond)
	defer cancel()
	n, err := a.client.Eval(ctx, countScript, []string{key, key + ":ban"}, int64(r.WindowSeconds)*1000, r.MaxRequests, int64(r.BanSeconds)*1000, uuid.NewString()).Int()
	if err != nil {
		if ctx.Err() != context.Canceled {
			a.setStatus(0, "Redis CC unavailable")
		}
		return local
	}
	return n == 1
}
