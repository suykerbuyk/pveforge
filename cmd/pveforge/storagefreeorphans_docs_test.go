package main

import (
	"os"
	"regexp"
	"testing"
)

// docAnchor fails when the anchored expression is ABSENT (instrument 23): a
// docs test that passes on text that no longer says the thing is a lie.
func docAnchor(t *testing.T, surface, text, expr string) {
	t.Helper()
	re := regexp.MustCompile(expr)
	if !re.MatchString(text) {
		t.Errorf("%s: anchor %q is absent", surface, expr)
	}
}

const (
	anchorCompound = `base-<T>-[^\n]*/vm-<vmid>-`
	anchorKeep     = `KEEP THE\s+VOLUME`
)

func TestStorageFreeOrphans_DocsSayCompoundVolid(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	changes, err := os.ReadFile("../../CHANGES.md")
	if err != nil {
		t.Fatal(err)
	}
	man, err := os.ReadFile("../../docs/man/pveforge-storage-free-orphans.1")
	if err != nil {
		t.Fatal(err)
	}
	long := newStorageFreeOrphansCmd().Long

	docAnchor(t, "README row", string(readme), "(?m)^\\| `storage free-orphans <target> <storage> <vmid>` \\|[^\\n]*`zfspool`[^\\n]*"+anchorKeep)
	docAnchor(t, "README owed list", string(readme), "(?s)`storage free-orphans` on a ZFS linked clone.*L1,.*L2,.*L3,.*L4,.*L5,.*owed a live run")
	docAnchor(t, "man page", string(man), `(?s)\(status type zfspool\) only, a leaked linked clone's compound volid\nbase-<T>-<name>/vm-<vmid>-<name>.*KEEP THE\nVOLUME of a leaked ZFS linked clone`)
	docAnchor(t, "Long", long, `(?s)zfspool\).*only.*`+anchorCompound)
	docAnchor(t, "Long keep", long, anchorKeep)
	docAnchor(t, "Long scope", long, `(?s)On a SHARED storage the scanner re-reads.*skipped,\s+a note\s+says so on stderr.*On an unshared storage a status that cannot be\s+read or carries no type is the existing fatal refusal`)
	docAnchor(t, "CHANGES scope", string(changes), `(?s)On shared\s+storage, if the scanner's own second read.*on unshared storage a status that cannot be read or has no type is the\s+existing fatal refusal`)
	docAnchor(t, "Long never base", long, `never selected and never deleted`)
	// The handoff names no standalone destructive command (ruling R3).
	for name, text := range map[string]string{"README": string(readme), "Long": long} {
		if regexp.MustCompile(`zfs destroy`).MatchString(text) {
			t.Errorf("%s names a standalone destructive command", name)
		}
	}
}
