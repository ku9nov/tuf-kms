package canonical

import (
	"encoding/json"
	"testing"
)

// Numbers must survive decode/encode untouched: a version that becomes 5e+00
// would silently change the bytes we sign.
func TestNumbersSurviveRoundTrip(t *testing.T) {
	in := []byte(`{"version":5,"threshold":1,"big":9007199254740993}`)

	d, err := Decode(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Encode(d)
	if err != nil {
		t.Fatal(err)
	}

	want := `{"big":9007199254740993,"threshold":1,"version":5}`
	if string(out) != want {
		t.Fatalf("got  %s\nwant %s", out, want)
	}
}

func TestEncodeSortsKeysAndIsStable(t *testing.T) {
	d, err := Decode([]byte(`{"b":1,"a":{"d":true,"c":null},"z":["x","y"]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"c":null,"d":true},"b":1,"z":["x","y"]}`

	for i := 0; i < 10; i++ {
		out, err := Encode(d)
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != want {
			t.Fatalf("run %d: got %s, want %s", i, out, want)
		}
	}
}

func TestDeepCopyDoesNotAlias(t *testing.T) {
	d, err := Decode([]byte(`{"signed":{"roles":{"root":{"keyids":["a"],"threshold":1}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	c := CopyDoc(d)

	signed := c["signed"].(map[string]any)
	roles := signed["roles"].(map[string]any)
	root := roles["root"].(map[string]any)
	root["keyids"] = []any{"b"}
	root["threshold"] = json.Number("9")

	orig := d["signed"].(map[string]any)["roles"].(map[string]any)["root"].(map[string]any)
	if orig["keyids"].([]any)[0] != "a" {
		t.Fatal("mutating the copy changed the original keyids")
	}
	if orig["threshold"].(json.Number).String() != "1" {
		t.Fatal("mutating the copy changed the original threshold")
	}
}

func TestUnknownFieldsArePreserved(t *testing.T) {
	in := `{"custom":{"vendor":"x"},"version":1}`
	d, err := Decode([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Encode(CopyDoc(d))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != in {
		t.Fatalf("got %s, want %s", out, in)
	}
}

func TestIntAcceptsDecodedAndInMemoryNumbers(t *testing.T) {
	decoded, err := Decode([]byte(`{"version":7}`))
	if err != nil {
		t.Fatal(err)
	}
	inMemory := Doc{"version": 7}

	for name, d := range map[string]Doc{"decoded": decoded, "in-memory": inMemory} {
		got, err := Int(d, "version")
		if err != nil || got != 7 {
			t.Fatalf("%s: got %d, %v", name, got, err)
		}
	}

	if _, err := Int(Doc{"version": "7"}, "version"); err == nil {
		t.Fatal("a string version must be rejected")
	}
	if _, err := Int(Doc{"version": 1.5}, "version"); err == nil {
		t.Fatal("a fractional version must be rejected")
	}
}
