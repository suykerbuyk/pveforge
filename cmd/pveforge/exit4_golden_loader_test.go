package main

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

// D3: the OLD-golden loader is strict. Each malformed line is rejected with a
// message naming the line; the real golden loads (non-vacuity: 72 lines of data
// and header, the row set the matrix pins).
func TestExit4Golden_LoaderIsStrict(t *testing.T) {
	const ok = "row a\t1 1 1 1 1 1 1 1 1 1\n"
	if got, err := parseExit4Golden(strings.NewReader("# header\n\n" + ok)); err != nil || len(got) != 1 || got["row a"]["wrong"] != 1 {
		t.Fatalf("control (a well-formed file) did not load: %v %v", got, err)
	}
	for name, line := range map[string]string{
		"trailing junk":      "row b\t1 1 1 1 1 1 1 1 1 1junk",
		"junk in the middle": "row b\t1 1 x1 1 1 1 1 1 1 1",
		"empty field":        "row b\t1 1  1 1 1 1 1 1 1",
		"trailing space":     "row b\t1 1 1 1 1 1 1 1 1 1 ",
		"leading space":      "row b\t 1 1 1 1 1 1 1 1 1 1",
		"too few fields":     "row b\t1 1 1",
		"extra field":        "row b\t1 1 1 1 1 1 1 1 1 1 1",
		"plus sign":          "row b\t+1 1 1 1 1 1 1 1 1 1",
		"minus sign":         "row b\t1 1 1 1 1 1 1 1 1 -1",
		"tab inside":         "row b\t1 1 1 1 1\t1 1 1 1 1",
		"no tab":             "row b 1 1 1 1 1 1 1 1 1 1",
		"empty name":         "\t1 1 1 1 1 1 1 1 1 1",
		"non-ascii digit":    "row b\t١ 1 1 1 1 1 1 1 1 1",
	} {
		_, err := parseExit4Golden(strings.NewReader("# h\n" + ok + line + "\n"))
		if err != nil && strings.Contains(err.Error(), "twice") {
			t.Errorf("%s: rejected only as a duplicate row, not for its own defect (the case proves nothing): %v", name, err)
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted %q", name, line)
			continue
		}
		if !strings.Contains(err.Error(), "line 3") {
			t.Errorf("%s: the error does not name the line (3): %v", name, err)
		}
	}
	if _, err := parseExit4Golden(strings.NewReader(ok + ok)); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("a duplicate row was accepted or not named: %v", err)
	}
	// the scanner's own error is checked (a read failure is not a short file)
	boom := errors.New("boom")
	if _, err := parseExit4Golden(iotest.ErrReader(boom)); !errors.Is(err, boom) {
		t.Errorf("a read error was swallowed: %v", err)
	}
	if _, err := parseExit4Golden(strings.NewReader(ok + strings.Repeat("x", 1<<20) + "\n")); err == nil {
		t.Errorf("an over-long line (bufio.ErrTooLong) was swallowed")
	}
}

func TestExit4Golden_TheRealGoldenLoads(t *testing.T) {
	g := loadExit4Golden(t)
	want := len(exit4AllWriteRows()) + len(exit4ReadRows())
	if want == 0 || len(g) != want {
		t.Fatalf("the real golden has %d rows, want the %d the matrix pins", len(g), want)
	}
}
