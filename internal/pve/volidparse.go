package pve

import (
	"context"
	"strconv"
	"strings"
)

// zfsPoolType is the only storage type whose content listing can carry the
// compound linked-clone volid "<storage>:base-<T>-<name>/vm-<C>-<name>"
// (PVE's ZFSPoolPlugin::list_images). The compound shape is selected ONLY on a
// storage whose validated status type is exactly this.
const zfsPoolType = "zfspool"

// maxVolidComponentBytes caps each WHOLE component ("vm-<id>-<name>" and
// "base-<id>-<name>"): OpenZFS limits a dataset name component to 255 bytes, and
// the owner zvol name is one component.
const maxVolidComponentBytes = 255

// compoundVolid is the parse of a ZFS linked-clone volid. VM disks only:
// container linked clones (subvol-/basevol-) are rootdir content, excluded by
// claimableContentTypes before this parser is ever reached.
type compoundVolid struct {
	BaseVMID  int // T in base-<T>-<name>
	OwnerVMID int // C in vm-<C>-<name>
}

// parseCompoundVolid parses "<storage>:base-<T>-<name>/vm-<C>-<name>"
// structurally. It returns ok=false for anything else: a plain volid, a base
// row, a second slash, an owner that is not "vm-", a different storage prefix,
// a vmid with a sign or leading zero, a name outside PVE's class
// [a-zA-Z0-9_.:-]+ (no alphanumeric-first rule), or a component ("vm-<id>-<name>"
// or "base-<id>-<name>") longer than 255 bytes. A ".." run inside a name IS
// accepted: it is in PVE's $ZFS_CHAR_RE class and legal in a ZFS name, and the
// whole volid is path-escaped when sent, so it cannot traverse.
//
// Noncanonical digit spellings (a sign, a leading zero) fail CLOSED although PVE's
// own "\d+" would accept some: a volid is only ever deleted when the numeric
// "vmid" field, the requested vmid and the id in the name all agree, and PVE emits
// the owner's canonical decimal id; a spelling that differs from that is
// malformed data, never a case to resolve. It never panics.
func parseCompoundVolid(storage, volid string) (compoundVolid, bool) {
	var zero compoundVolid
	rest, found := strings.CutPrefix(volid, storage+":")
	if !found {
		return zero, false
	}
	base, owner, found := strings.Cut(rest, "/")
	if !found || strings.Contains(owner, "/") {
		return zero, false
	}
	t, ok := parseVolidComponent(base, "base-")
	if !ok {
		return zero, false
	}
	c, ok := parseVolidComponent(owner, "vm-")
	if !ok || t == c {
		return zero, false
	}
	return compoundVolid{BaseVMID: t, OwnerVMID: c}, true
}

// parseVolidComponent parses "<prefix><vmid>-<name>" and returns the vmid.
func parseVolidComponent(s, prefix string) (int, bool) {
	body, found := strings.CutPrefix(s, prefix)
	if !found {
		return 0, false
	}
	if len(s) > maxVolidComponentBytes {
		return 0, false
	}
	digits, name, found := strings.Cut(body, "-")
	if !found || !validVolidVMID(digits) || !validVolidName(name) {
		return 0, false
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return 0, false
	}
	return n, true
}

// validVolidVMID is [1-9][0-9]*: no sign, no leading zero, ASCII digits only.
func validVolidVMID(s string) bool {
	if s == "" || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validVolidName is PVE's $ZFS_CHAR_RE class [a-zA-Z0-9_.:-]+ (the component's
// length bound is applied by the caller, on the whole component).
func validVolidName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		case b == '_', b == '.', b == ':', b == '-':
		default:
			return false
		}
	}
	return true
}

type orphanNoteKey struct{}

// WithOrphanNotes returns a context whose orphan scans report NON-FATAL notes
// (for example "the storage type could not be validated; compound volids were
// skipped") to sink. Without it a note is dropped; it is never an error.
func WithOrphanNotes(ctx context.Context, sink func(string)) context.Context {
	return context.WithValue(ctx, orphanNoteKey{}, sink)
}

func orphanNote(ctx context.Context, msg string) {
	if sink, ok := ctx.Value(orphanNoteKey{}).(func(string)); ok && sink != nil {
		sink(msg)
	}
}
