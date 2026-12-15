package diskencrypt

import (
	"strings"
	"testing"
)

func TestParseReencryptProgressJSONMeasured(t *testing.T) {
	line := `{"type":"progress","device_bytes":5368709120,"device_size":10737418240,"percent_complete":50.0}`
	p, err := ParseReencryptProgressJSON(line)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Measured {
		t.Fatal("expected Measured")
	}
	if p.BytesDone != 5368709120 || p.BytesTotal != 10737418240 {
		t.Fatalf("bytes=%d/%d", p.BytesDone, p.BytesTotal)
	}
	if p.Percent < 49.9 || p.Percent > 50.1 {
		t.Fatalf("percent=%v", p.Percent)
	}
}

func TestParseReencryptProgressJSONDerivesPercentFromBytes(t *testing.T) {
	line := `{"type":"progress","device_bytes":100,"device_size":400}`
	p, err := ParseReencryptProgressJSON(line)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Measured || p.Percent < 24.9 || p.Percent > 25.1 {
		t.Fatalf("got %+v", p)
	}
}

func TestParseReencryptProgressJSONIgnoresNonProgress(t *testing.T) {
	p, err := ParseReencryptProgressJSON(`{"type":"start"}`)
	if err != nil {
		t.Fatal(err)
	}
	if p.Measured {
		t.Fatal("start event must not claim measured percent")
	}
}

func TestReencryptProgressPlainNeverGuesses(t *testing.T) {
	unk := ReencryptProgress{}
	s := unk.PlainLine()
	if strings.Contains(s, "%") {
		t.Fatalf("unmeasured must not show a percent: %q", s)
	}
	m := ReencryptProgress{Measured: true, BytesDone: 50, BytesTotal: 100, Percent: 50}
	s = m.PlainLine()
	if !strings.Contains(s, "50") || !strings.Contains(s, "100") {
		t.Fatalf("measured line must show bytes: %q", s)
	}
}
