package pve

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// differentialRef is a SECOND IMPLEMENTATION of the same grammar (an anchored RE2
// expression plus the rules RE2 cannot say). It is NOT an independent statement of
// PVE's or ZFS's behaviour: it shares the grammar decisions with parseCompoundVolid
// (the name class, the 255-byte component bound, T != C, canonical ids). It catches
// an implementation slip between two codings of one grammar, nothing more; the
// externally-derived boundary cases are in TestParseCompoundVolid_ExternalBoundaries.
var differentialRef = regexp.MustCompile(`^z:(base-([1-9][0-9]*)-[A-Za-z0-9_.:-]+)/(vm-([1-9][0-9]*)-[A-Za-z0-9_.:-]+)$`)

func differentialAccepts(v string) (t, c string, ok bool) {
	m := differentialRef.FindStringSubmatch(v)
	if m == nil || len(m[1]) > 255 || len(m[3]) > 255 || m[2] == m[4] {
		return "", "", false
	}
	// an id that does not fit an int is refused (fail closed), as the parser does
	for _, id := range []string{m[2], m[4]} {
		if _, err := strconv.Atoi(id); err != nil {
			return "", "", false
		}
	}
	return m[2], m[4], true
}

// TestParseCompoundVolid_ExternalBoundaries pins boundaries taken from the
// sources, not from this parser:
//   - PVE src/PVE/Storage/ZFSPoolPlugin.pm: $ZFS_CHAR_RE is [a-zA-Z0-9\-_.:] and
//     parse_volname is
//     ^(((base|basevol)-(\d+)-$ZFS_CHAR_RE+)/)?((base|basevol|vm|subvol)-(\d+)-$ZFS_CHAR_RE+)$ :
//     at most one slash, a ".." run is allowed, any name char is allowed first, and
//     there is no length check in PVE itself.
//   - OpenZFS zfs(8) "Dataset names" / lib/libzfs zfs_namecheck.c: a dataset path
//     component may use alphanumerics and "-_.:" (and space, which PVE's class
//     excludes), and the whole name is at most 255 bytes (ZFS_MAX_DATASET_NAME_LEN
//     is 256 including the NUL); a component of just "." or ".." is reserved, which
//     cannot happen here because every component starts with "vm-" or "base-".
//
// Deliberate divergence, fail-closed: PVE's \d+ accepts "0" and "05"; this parser
// refuses a non-canonical id (see parseCompoundVolid).
func TestParseCompoundVolid_ExternalBoundaries(t *testing.T) {
	pad := func(prefix string, n int) string { return prefix + strings.Repeat("a", n-len(prefix)) }
	for _, tc := range []struct {
		why   string
		volid string
		ok    bool
	}{
		{"PVE class admits a '..' run; ZFS allows it inside a component", "z:base-9-disk-0/vm-5-a..b", true},
		{"a name that is only dots is still inside the class", "z:base-9-disk-0/vm-5-..", true},
		{"'..' in the base component", "z:base-9-a..b/vm-5-disk-0", true},
		{"PVE has no alphanumeric-first rule: leading '.'", "z:base-9-disk-0/vm-5-.x", true},
		{"leading '-'", "z:base-9-disk-0/vm-5--x", true},
		{"leading '_'", "z:base-9-disk-0/vm-5-_x", true},
		{"':' is in the class", "z:base-9-disk-0/vm-5-a:b", true},
		{"a space is OpenZFS-legal but outside PVE's class: refused", "z:base-9-disk-0/vm-5-a b", false},
		{"id: a large canonical id", "z:base-9-disk-0/vm-999999999-disk-0", true},
		{"id: PVE's \\d+ accepts a leading zero; this parser fails closed", "z:base-9-disk-0/vm-05-disk-0", false},
		{"id: PVE's \\d+ accepts 0; fails closed", "z:base-9-disk-0/vm-0-disk-0", false},
		{"id: non-digit", "z:base-9-disk-0/vm-x-disk-0", false},
		{"at most one slash (PVE regex)", "z:base-9-disk-0/vm-5-disk-0/vm-6-disk-0", false},
		{"owner component exactly 255 bytes (OpenZFS component limit)", "z:base-9-disk-0/" + pad("vm-5-", 255), true},
		{"owner component 256 bytes", "z:base-9-disk-0/" + pad("vm-5-", 256), false},
		{"base component exactly 255 bytes", "z:" + pad("base-9-", 255) + "/vm-5-disk-0", true},
		{"base component 256 bytes", "z:" + pad("base-9-", 256) + "/vm-5-disk-0", false},
	} {
		if _, ok := parseCompoundVolid("z", tc.volid); ok != tc.ok {
			t.Errorf("%s: parse(%.60q) ok=%v; want %v", tc.why, tc.volid, ok, tc.ok)
		}
	}
}

func TestParseCompoundVolid_LiteralTable(t *testing.T) {
	for _, tc := range []struct {
		volid  string
		ok     bool
		t, own int
	}{
		{"z:base-9-disk-0/vm-5-disk-0", true, 9, 5},
		{"z:base-123-disk-1/vm-4567-disk-12", true, 123, 4567},
		{"z:base-9-.x/vm-5-disk-0", true, 9, 5},
		{"z:base-9-disk-0/vm-5-a:b", true, 9, 5},
		{"z:base-9-disk-0", false, 0, 0},                         // base row
		{"z:vm-5-disk-0", false, 0, 0},                           // plain
		{"z:base-5-disk-0/vm-5-disk-1", false, 0, 0},             // T == vmid
		{"z:base-9-disk-0/base-5-disk-0", false, 0, 0},           // owner is a base
		{"z:base-9-disk-0/vm-5-disk-0/vm-5-disk-1", false, 0, 0}, // second slash
		{"y:base-9-disk-0/vm-5-disk-0", false, 0, 0},             // other storage
		{"z:base-9-disk-0/vm-05-disk-0", false, 0, 0},
		{"z:base-9-disk-0/vm-+5-disk-0", false, 0, 0},
		{"z:base-9-disk-0/vm-5-", false, 0, 0},
		{"z:base-9-disk-0/vm-5-a..b", true, 9, 5},
		{"z:base-9-disk-0/vm-99999999999999999999-disk-0", false, 0, 0}, // overflow
		{"", false, 0, 0},
		{"z:", false, 0, 0},
		{"z:/", false, 0, 0},
	} {
		got, ok := parseCompoundVolid("z", tc.volid)
		if ok != tc.ok || (ok && (got.BaseVMID != tc.t || got.OwnerVMID != tc.own)) {
			t.Errorf("parseCompoundVolid(%q) = %+v, %v; want ok=%v T=%d C=%d", tc.volid, got, ok, tc.ok, tc.t, tc.own)
		}
	}
}

// The generated hostile corpus: every single-byte mutation (replace, insert,
// delete at every position, all 256 byte values) of valid seeds. The parser must
// never panic and must accept EXACTLY what the second implementation
// (differentialRef) accepts. This is a DIFFERENTIAL IMPLEMENTATION test, not an
// independent oracle: both share the grammar.
func TestParseCompoundVolid_DifferentialCorpusAgreesWithSecondImplementation(t *testing.T) {
	seeds := []string{
		"z:base-9-disk-0/vm-5-disk-0",
		"z:base-12-a_b.c:d-e/vm-345-x",
		"z:base-9-disk-0/vm-5-" + strings.Repeat("n", 250),
		"z:base-9-a..b/vm-5-x..y",
	}
	checked, accepted := 0, 0
	check := func(v string) {
		checked++
		got, ok := parseCompoundVolid("z", v)
		ot, oc, ook := differentialAccepts(v)
		if ok != ook {
			t.Fatalf("parse(%q) ok=%v, differential ok=%v", v, ok, ook)
		}
		if ok {
			accepted++
			if strconv.Itoa(got.BaseVMID) != ot || strconv.Itoa(got.OwnerVMID) != oc {
				t.Fatalf("parse(%q) = %+v; differential T=%s C=%s", v, got, ot, oc)
			}
		}
	}
	for _, seed := range seeds {
		check(seed)
		for i := 0; i <= len(seed); i++ {
			for b := 0; b < 256; b++ {
				ch := string([]byte{byte(b)})
				check(seed[:i] + ch + seed[i:]) // insert
				if i < len(seed) {
					check(seed[:i] + ch + seed[i+1:]) // replace
				}
			}
			if i < len(seed) {
				check(seed[:i] + seed[i+1:]) // delete
			}
		}
	}
	if checked < 100000 || accepted == 0 {
		t.Fatalf("corpus too small or never accepts: checked=%d accepted=%d", checked, accepted)
	}
}

func FuzzParseCompoundVolid(f *testing.F) {
	for _, s := range []string{"z:base-9-disk-0/vm-5-disk-0", "z:vm-5-disk-0", "z:base-9-disk-0", "\x00", "z:base-9-disk-0/vm-5-a\x00b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		got, ok := parseCompoundVolid("z", v)
		_, _, ook := differentialAccepts(v)
		if ok != ook {
			t.Fatalf("parse(%q) ok=%v, differential ok=%v (%+v)", v, ok, ook, got)
		}
	})
}
