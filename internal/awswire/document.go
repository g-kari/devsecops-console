package awswire

import "unicode/utf8"

// ValidDocument applies the same duplicate key and nesting limits as DecodePages
// to a single bounded EventBridge envelope.
func ValidDocument(body []byte, limit int) bool {
	return len(body) > 0 && len(body) <= limit && utf8.Valid(body) && uniqueJSON(body)
}
