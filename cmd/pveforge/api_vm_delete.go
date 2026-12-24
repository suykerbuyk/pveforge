package main

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// `api delete` refuses a QEMU VM's own path: that DELETE destroys the VM with
// none of `vm destroy`'s in-flight check, confirmation or gone-proof. PVE
// unescapes a request path once and splits it on runs of "/"
// (pve-http-server AnyEvent.pm, pve-common RESTHandler.pm), so the argument
// is matched as PVE could read it, however it is spelled. It errs towards
// refusing: PVE has no other DELETE at this depth, so whatever stands for the
// node and the VMID is refused.

var deleteHintNode = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// qemuVMDeletePath reports whether a DELETE of rawPath addresses a QEMU VM's
// own path, and the node and VMID segments it was read with.
func qemuVMDeletePath(rawPath string) (node, vmid string, ok bool) {
	c := rawPath
	if i := strings.IndexAny(c, "?#"); i >= 0 {
		c = c[:i] // the query, and a fragment Go drops, are not the path
	}
	for {
		for _, view := range []string{c, path.Clean("/" + c)} {
			segs := strings.FieldsFunc(view, func(r rune) bool { return r == '/' })
			if n := len(segs); n >= 4 && strings.EqualFold(segs[n-4], "nodes") && strings.EqualFold(segs[n-2], "qemu") {
				return segs[n-3], segs[n-1], true
			}
		}
		next, err := url.PathUnescape(c)
		if err != nil || next == c {
			return "", "", false
		}
		c = next
	}
}

// refuseQEMUVMDelete is the refusal of such a DELETE, or nil.
func refuseQEMUVMDelete(rawPath string) error {
	node, vmid, ok := qemuVMDeletePath(rawPath)
	if !ok {
		return nil
	}
	if !canonicalVMID.MatchString(vmid) {
		vmid = "<vmid>"
	}
	if !deleteHintNode.MatchString(node) {
		node = "<node>"
	}
	return fmt.Errorf("api delete of a QEMU VM is refused: %q would destroy a VM with no in-flight check, confirmation or gone-proof; use: pveforge vm destroy <target-id> %s --yes (with a target whose node is %s)", boundErrText(rawPath), vmid, node)
}
