package process

import "testing"

func TestParseStatsOutput(t *testing.T) {
	cases := map[string]string{
		// Xray >= 26.x emits int64 as a JSON number.
		"number": `{"stat":[{"name":"user>>>u2>>>traffic>>>uplink","value":142994},{"name":"user>>>u2>>>traffic>>>downlink","value":264823}]}`,
		// Older Xray releases emit it as a quoted string.
		"string": `{"stat":[{"name":"user>>>u2>>>traffic>>>uplink","value":"142994"},{"name":"user>>>u2>>>traffic>>>downlink","value":"264823"}]}`,
	}
	for name, in := range cases {
		m, ok := parseStatsOutput([]byte(in))
		if !ok {
			t.Fatalf("%s: parse failed", name)
		}
		if m["user>>>u2>>>traffic>>>uplink"] != 142994 || m["user>>>u2>>>traffic>>>downlink"] != 264823 {
			t.Fatalf("%s: got %v", name, m)
		}
	}
	// An idle node reports no counters at all: still a successful (empty) read.
	if m, ok := parseStatsOutput([]byte(`{}`)); !ok || len(m) != 0 {
		t.Fatalf("empty output: ok=%v m=%v", ok, m)
	}
	if _, ok := parseStatsOutput([]byte(`not json`)); ok {
		t.Fatal("garbage must not parse")
	}
}
