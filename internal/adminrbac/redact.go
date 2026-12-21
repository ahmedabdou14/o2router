package adminrbac

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Redacted replaces a removed secret.
const Redacted = "<redacted>"

// virtualKeyPrefix starts every virtual key Bifrost generates.
const virtualKeyPrefix = "sk-bf-"

// lenient accepts what encoding/json accepts. Invalid UTF-8 becomes U+FFFD,
// which never forms the ASCII prefix, and two redacted names in one object
// come out the same.
var lenient = []jsontext.Options{jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)}

// RedactVirtualKeys removes virtual key values from a JSON document: the value
// field of every object held by a virtual_key or virtual_keys field (the shape
// Bifrost's own Warp redaction targets), and any string or member name anywhere
// that contains a generated key once unescaped. A value written as a secret
// reference keeps its ref and type so the UI can still show where it comes
// from. Numbers keep their exact text, and strings are written back exactly as
// they were checked. A document that is not a single JSON value is an error, so
// the caller can fail closed.
func RedactVirtualKeys(body []byte) ([]byte, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(body), lenient...)
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out, lenient...)
	if err := copyValue(dec, enc, false); err != nil {
		// A syntax error names the members on its path, which may be keys, and
		// callers log it.
		if se, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
			err = fmt.Errorf("adminrbac: invalid JSON at byte %d: %w", se.ByteOffset, se.Err)
		}
		return nil, err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errors.New("adminrbac: trailing data after JSON value")
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// HasVirtualKey reports whether body may hold a generated virtual key: in plain
// text, or behind a JSON \u escape that a reader would decode into one.
func HasVirtualKey(body []byte) bool {
	return bytes.Contains(body, []byte(virtualKeyPrefix)) || bytes.Contains(body, []byte(`\u`))
}

// copyValue copies the next value from dec to enc. held is true for a value
// held by a virtual_key or virtual_keys member.
func copyValue(dec *jsontext.Decoder, enc *jsontext.Encoder, held bool) error {
	switch dec.PeekKind() {
	case jsontext.KindBeginObject:
		return copyObject(dec, enc, held, false)
	case jsontext.KindBeginArray:
		if err := copyToken(dec, enc); err != nil {
			return err
		}
		for dec.PeekKind() != jsontext.KindEndArray {
			if err := copyValue(dec, enc, held); err != nil {
				return err
			}
		}
		return copyToken(dec, enc)
	default:
		return copyToken(dec, enc)
	}
}

// copyObject copies an object. In a held object the value member is a key, or
// a secret object ({"value", "ref", "type"}) whose value member is the key.
func copyObject(dec *jsontext.Decoder, enc *jsontext.Encoder, held, secret bool) error {
	if err := copyToken(dec, enc); err != nil {
		return err
	}
	for dec.PeekKind() != jsontext.KindEndObject {
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		name := tok.String()
		if err := writeToken(enc, tok); err != nil {
			return err
		}
		switch {
		case name != "value" || !held && !secret:
			err = copyValue(dec, enc, name == "virtual_key" || name == "virtual_keys")
		case held && dec.PeekKind() == jsontext.KindBeginObject:
			err = copyObject(dec, enc, false, true)
		case held && dec.PeekKind() == jsontext.KindNull:
			err = copyToken(dec, enc)
		default:
			if err = dec.SkipValue(); err == nil {
				err = enc.WriteToken(jsontext.String(Redacted))
			}
		}
		if err != nil {
			return err
		}
	}
	return copyToken(dec, enc)
}

func copyToken(dec *jsontext.Decoder, enc *jsontext.Encoder) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	return writeToken(enc, tok)
}

// writeToken writes tok, or Redacted in place of a string holding a key.
func writeToken(enc *jsontext.Encoder, tok jsontext.Token) error {
	if tok.Kind() == jsontext.KindString && strings.Contains(tok.String(), virtualKeyPrefix) {
		tok = jsontext.String(Redacted)
	}
	return enc.WriteToken(tok)
}
