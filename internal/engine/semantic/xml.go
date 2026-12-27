package semantic

import (
	"bytes"
	"encoding/xml"
	"strings"
)

// Inspect attribute values and contiguous element text independently.
// The standard decoder has no external resolver or custom entities. The
// envelope has already been scanned, including any unparsed remainder.
func (s *fieldInspector) xmlFields(data []byte) {
	const maxDepth, maxFields = 64, 1024
	d := xml.NewDecoder(bytes.NewReader(data))
	depth, remaining := 0, maxFields
	var text strings.Builder
	emit := func(v string) {
		if v = strings.TrimSpace(v); v != "" {
			remaining--
			s.inspect(field{Location: "xml", Value: v, private: true})
		}
	}
	for remaining > 0 {
		tok, err := d.Token()
		if err != nil {
			return
		}
		switch x := tok.(type) {
		case xml.CharData:
			if depth > 0 {
				text.Write(x)
			}
			continue
		case xml.Comment, xml.ProcInst:
			continue
		}
		// Adjacent CDATA and character references form a single value,
		// but two siblings never contribute to the same expression.
		emit(text.String())
		text.Reset()
		switch x := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > maxDepth {
				return
			}
			for _, a := range x.Attr {
				if remaining == 0 {
					return
				}
				if a.Name.Space != "xmlns" && !(a.Name.Space == "" && a.Name.Local == "xmlns") {
					emit(a.Value)
				}
			}
		case xml.EndElement:
			depth--
		}
	}
}
