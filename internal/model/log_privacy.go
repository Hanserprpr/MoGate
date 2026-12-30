package model

import (
	"regexp"
	"strings"
)

var originLine = regexp.MustCompile("(?im)^(x[-_]origin[-_]verify[ \\t]*:)[^\\r\\n]*")

// Mask both copies, including old snapshots and reports from older nodes.
// Do not rewrite the request that the gateway forwards to the origin.
func (e *AttackEvent) MaskOriginHeader() {
	for name, value := range e.Headers {
		if strings.EqualFold(strings.ReplaceAll(name, "_", "-"), "X-Origin-Verify") {
			e.Headers[name] = "[redacted]"
			if value != "" && value != "[redacted]" && strings.Contains(value, e.MatchedPayload) && e.MatchedPayload != "" {
				e.MatchedPayload = "[redacted]"
			}
		}
	}
	if originLine.MatchString(e.RawRequest) {
		e.RawRequest = originLine.ReplaceAllString(e.RawRequest, "$1 [redacted]")
	}
}
