package secretjson

import (
	"encoding/json"
	"testing"
)

func TestUnescape_MatchesEncodingJSON(t *testing.T) {
	for _, s := range []string{
		``, `plain`, `a\"b`, `\\\/\b\f\n\r\t`, `é`, `€`, `😀`, `\ud800`, `\ud800x`, `\udc00`,
		`\ud800A`, `😀\ud83d`, `cafÃ©`, "raw \xc3\xa9",
	} {
		var want string
		if err := json.Unmarshal([]byte(`"`+s+`"`), &want); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		dst := make([]byte, len(s))
		if got := string(dst[:Unescape(dst, []byte(s))]); got != want {
			t.Errorf("%s: got %q, want %q", s, got, want)
		}
	}
}

func TestUnescapeValue_RefusesALoneSurrogate_AndAcceptsAPair(t *testing.T) {
	for s, want := range map[string]bool{
		`plain`: true, `\ud83d\ude00`: true, `😀`: true, `\u00e9`: true,
		`\ud800`: false, `\ud800x`: false, `\udc00`: false, `\ud800A`: false, `😀\ud83d`: false, `\ud83d\u0041`: false, `\ude00\ud83d`: false,
	} {
		dst := make([]byte, len(s))
		n, ok := UnescapeValue(dst, []byte(s))
		if ok != want {
			t.Errorf("%s: ok = %v; want %v", s, ok, want)
		}
		if n != Unescape(make([]byte, len(s)), []byte(s)) {
			t.Errorf("%s: wrote %d bytes, unlike Unescape", s, n)
		}
	}
}

func TestMembers_WalksEveryKindOfValue(t *testing.T) {
	data := []byte(` { "s" : "a\"}" , "n":-1.5e3,"t":true,"f":false,"z":null,"o":{"x":[1,{"y":"]"}]},"a":[ ],"e":{}} `)
	if !IsObject(data) {
		t.Fatal("not an object")
	}
	var names, values []string
	end := Members(data, SkipSpace(data, 0), func(m Member) bool {
		names = append(names, m.Name())
		values = append(values, string(data[m.Start:m.End]))
		return true
	})
	wantValues := []string{`"a\"}"`, `-1.5e3`, `true`, `false`, `null`, `{"x":[1,{"y":"]"}]}`, `[ ]`, `{}`}
	if len(values) != len(wantValues) {
		t.Fatalf("got %q", values)
	}
	for i := range values {
		if values[i] != wantValues[i] {
			t.Errorf("%s: got %s, want %s", names[i], values[i], wantValues[i])
		}
	}
	if SkipSpace(data, end) != len(data) {
		t.Errorf("ended at %d", end)
	}
}

func TestIsObject(t *testing.T) {
	for s, want := range map[string]bool{`{}`: true, ` {"a":1} `: true, `[]`: false, `"x"`: false, `{"a":1}{}`: false, `{"a":}`: false, ``: false} {
		if IsObject([]byte(s)) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

// FuzzMembers checks the walker against encoding/json on every valid object: the same members, in
// order, each string value unescaped exactly as encoding/json decodes it.
func FuzzMembers(f *testing.F) {
	for _, seed := range []string{`{"a":"b"}`, `{"a":{"b":["c",1,null]},"d":"é😀"}`, `{"":""," ":[{}]}`, `{"a":"\\\"\/"}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		data := []byte(s)
		if !IsObject(data) {
			return
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatalf("encoding/json refused a valid object: %v", err)
		}
		Members(data, SkipSpace(data, 0), func(m Member) bool {
			value := data[m.Start:m.End]
			if !json.Valid(value) {
				t.Fatalf("member %q: %q isn't one value", m.Name(), value)
			}
			if KindAt(data, m.Start) == String {
				var want string
				if err := json.Unmarshal(value, &want); err != nil {
					t.Fatal(err)
				}
				content := StringContent(data, m.Start, m.End)
				dst := make([]byte, len(content))
				if got := string(dst[:Unescape(dst, content)]); got != want {
					t.Fatalf("got %q, want %q", got, want)
				}
			}
			var name string
			if err := json.Unmarshal(append(append([]byte{'"'}, m.RawName...), '"'), &name); err != nil || name != m.Name() || !m.NameIs(name) {
				t.Fatalf("name %q: got %q", name, m.Name())
			}
			return true
		})
	})
}

func TestDuplicateMember_FindsAnExactDuplicateAtAnyDepth(t *testing.T) {
	for doc, want := range map[string]string{
		`{"a":1,"a":2}`:                            "a",
		`{"x":{"b":1,"c":{"d":1,"d":2}}}`:          "d",
		`{"x":[{"e":1},{"f":1,"f":2}]}`:            "f",
		`[{"g":1,"g\u0000":2},{"h":1,"\u0068":2}]`: "h",
		`{"a":1,"A":2}`:                            "",
		`{"a":{"b":1},"b":{"a":1}}`:                "",
		`[1,"a",{"a":[]}]`:                         "",
		`"just a string"`:                          "",
	} {
		got, found := DuplicateMember([]byte(doc))
		if found != (want != "") || got != want {
			t.Errorf("%s: %q, %v; want %q", doc, got, found, want)
		}
	}
}
