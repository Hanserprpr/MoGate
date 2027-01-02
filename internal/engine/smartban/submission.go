package smartban

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/http"

	"mogate/internal/engine/bodyinspect"
	"mogate/internal/model"
)

type submissionID [sha256.Size]byte

// Derive an in-memory key only from bounded data the detectors already
// captured. Never read the socket or retain user data for scoring. Site and
// normalized client address already scope the pending hit list.
func submission(r *http.Request, v model.Verdict) submissionID {
	if r == nil || r.URL == nil || (v.Engine != "semantic" && v.Engine != "coraza") ||
		(r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch) {
		return submissionID{}
	}
	body := bodyinspect.Buffered(r)
	if len(body) == 0 || len(body) > 1<<20 || (r.ContentLength >= 0 && int64(len(body)) != r.ContentLength) {
		return submissionID{}
	}
	h := sha256.New()
	for _, part := range []string{r.Method, r.Host, r.URL.RequestURI(), r.Header.Get("Content-Type"), v.Engine, v.RuleID, v.MatchedPayload} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		h.Write(size[:])
		io.WriteString(h, part)
	}
	h.Write(body)
	var id submissionID
	h.Sum(id[:0])
	return id
}
