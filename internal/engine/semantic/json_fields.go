package semantic

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"
)

func (s *fieldInspector) inspectJSON(data []byte, canonical bool) bool {
	root := field{Location: "json", canonical: canonical}
	valid := utf8.Valid(data) && json.Valid(data)
	if valid {
		if text := jsonLayout(data); text != nil {
			_, ok := s.plainJSON(text, root, 0)
			return ok
		}
	}
	// The standard decoder handles escaped strings and surrogate pairs.
	// Inspect the readable prefix of malformed inputs before the raw view.
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return s.jsonFields(d, root, 0) && valid
}

// Layout escapes and the two HTML-safe comparisons cannot introduce
// string delimiters or backslashes. json.Valid already established that
// all escapes occur inside strings. Decode these into private scratch
// without altering the request. Fall back for all other escape sequences.
func jsonLayout(data []byte) []byte {
	i := bytes.IndexByte(data, '\\')
	if i < 0 {
		return data
	}
	// Keep scratch bounded even when a later escape requires fallback.
	if len(data) > documentBytes {
		return nil
	}
	var out []byte
	for i >= 0 {
		c, n := layoutEscape(data[i:])
		if n == 0 {
			return nil
		}
		if out == nil {
			out = make([]byte, 0, len(data))
		}
		out = append(out, data[:i]...)
		out = append(out, c)
		data = data[i+n:]
		i = bytes.IndexByte(data, '\\')
	}
	return append(out, data...)
}

// The caller supplies a slice starting at a backslash.
func layoutEscape(text []byte) (byte, int) {
	if len(text) >= 2 {
		switch text[1] {
		case 'n':
			return '\n', 2
		case 'r':
			return '\r', 2
		case 't':
			return '\t', 2
		case 'u':
			if bytes.HasPrefix(text, []byte("\\u003c")) {
				return '<', 6
			}
			if bytes.HasPrefix(text, []byte("\\u003e")) {
				return '>', 6
			}
		}
	}
	return 0, 0
}

// Only called after validating the original JSON. A quote necessarily ends
// the string, and an object key is the only string followed by a colon.
// Walk the verified syntax without boxing the tokens or building a map.
func (s *fieldInspector) plainJSON(data []byte, parent field, depth int) ([]byte, bool) {
	if depth > jsonMaxDepth {
		return nil, false
	}
	data = bytes.TrimLeft(data, " \r\n\t")
	binding := s.jsonBinding(parent.canonical)
	switch data[0] {
	case '{', '[':
		object := data[0] == '{'
		if !object && binding != nil && binding.document != nil {
			binding.invalid = true
		}
		data = data[1:]
		var seen map[string]bool
		if binding != nil && object {
			seen = make(map[string]bool)
		}
		for index := 0; ; index++ {
			data = bytes.TrimLeft(data, " \r\n\t")
			if data[0] == '}' || data[0] == ']' {
				return data[1:], true
			}
			child := parent
			if object {
				end := 1 + bytes.IndexByte(data[1:], '"')
				key := string(data[1:end])
				if binding != nil {
					binding.jsonStep(depth, index, key, seen)
				}
				child = s.jsonChild(parent, key)
				data = bytes.TrimLeft(data[end+1:], " \r\n\t")[1:]
			} else if binding != nil {
				binding.jsonStep(depth, index, "", nil)
			}
			var ok bool
			data, ok = s.plainJSON(data, child, depth+1)
			if !ok {
				return nil, false
			}
			data = bytes.TrimLeft(data, " \r\n\t")
			if data[0] == ',' {
				data = data[1:]
			}
		}
	case '"':
		end := 1 + bytes.IndexByte(data[1:], '"')
		parent.Value = string(data[1:end])
		if binding != nil {
			parent.editor = binding.match("json", binding.jsonPath[depth], parent.Value)
		}
		s.inspect(parent)
		return data[end+1:], true
	default:
		// Numeric, boolean and null values carry no string fields.
		end := bytes.IndexAny(data, ",}]")
		if end < 0 {
			end = len(data)
		}
		if binding != nil && binding.document != nil && end > metadataBytes &&
			len(bytes.TrimRight(data[:end], " \t\r\n")) > metadataBytes {
			binding.invalid = true
		}
		return data[end:], true
	}
}
