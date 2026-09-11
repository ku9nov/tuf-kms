package canonical

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"

	"github.com/secure-systems-lab/go-securesystemslib/cjson"
)

// Doc is a raw TUF document. We deliberately never decode metadata into typed
// structs: an unknown field dropped on a round trip changes the canonical bytes
// and the signature stops matching what the server verifies.
type Doc = map[string]any

// Decode keeps numbers as json.Number so they re-marshal exactly as they came in.
func Decode(b []byte) (Doc, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()

	var d Doc
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("decode json: %w", err)
	}
	return d, nil
}

func DecodeFile(path string) (Doc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	d, err := Decode(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return d, nil
}

// Encode produces the exact bytes that get signed and hashed.
func Encode(v any) ([]byte, error) {
	b, err := cjson.EncodeCanonical(v)
	if err != nil {
		return nil, fmt.Errorf("canonicalize: %w", err)
	}
	return b, nil
}

// Indent is for files a human reads; never feed its output to a signer.
func Indent(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal json: %w", err)
	}
	return append(b, '\n'), nil
}

func WriteFile(path string, v any) error {
	b, err := Indent(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func DeepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = DeepCopy(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = DeepCopy(val)
		}
		return out
	default:
		return v
	}
}

func CopyDoc(d Doc) Doc {
	return DeepCopy(d).(Doc)
}

// Object returns d[key] as a Doc, failing loudly instead of silently yielding nil.
func Object(d Doc, key string) (Doc, error) {
	v, ok := d[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("field %q is not an object", key)
	}
	return obj, nil
}

// Decoded documents hold json.Number; documents we build in memory hold plain
// Go integers. Both have to work.
func Int(d Doc, key string) (int64, error) {
	v, ok := d[key]
	if !ok {
		return 0, fmt.Errorf("missing field %q", key)
	}

	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, fmt.Errorf("field %q is not an integer: %w", key, err)
		}
		return i, nil
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case float64:
		if n != math.Trunc(n) {
			return 0, fmt.Errorf("field %q is not an integer", key)
		}
		return int64(n), nil
	}
	return 0, fmt.Errorf("field %q is not a number", key)
}

func String(d Doc, key string) (string, error) {
	v, ok := d[key]
	if !ok {
		return "", fmt.Errorf("missing field %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("field %q is not a string", key)
	}
	return s, nil
}
