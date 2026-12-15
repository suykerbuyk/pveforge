package idempotent

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The pure parsers behind `network dhcp ensure`: /etc/network/interfaces, a
// dhclient lease file, the client's argv, corosync.conf, /etc/hosts and the
// sectioned facts the node's read command prints. No I/O, no clock.

// ---- /etc/network/interfaces ------------------------------------------------

// blockKeywords start a new top-level block in an ifupdown interfaces file.
var blockKeywords = map[string]bool{
	"auto": true, "iface": true, "mapping": true, "source": true, "source-directory": true,
	"no-auto-down": true, "no-scripts": true, "rename": true,
}

type ifBlock struct {
	lines []string // each with its newline
	kw    string   // first field of the first line; "" for the preamble
	iface string   // for an iface block
	inet  string   // inet or inet6
	meth  string   // static, dhcp, ...
}

func firstField(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

func isBlockStart(line string) bool {
	k := firstField(line)
	return blockKeywords[k] || strings.HasPrefix(k, "allow-")
}

// splitInterfaces cuts the file into blocks. The concatenation of the blocks'
// lines is the input, byte for byte (TestSplitInterfaces_RoundTrips): comments
// and blank lines belong to the block above them.
func splitInterfaces(text string) []ifBlock {
	var blocks []ifBlock
	cur := ifBlock{}
	flush := func() {
		if len(cur.lines) > 0 {
			blocks = append(blocks, cur)
		}
	}
	for _, l := range strings.SplitAfter(text, "\n") {
		if l == "" {
			continue
		}
		if isBlockStart(l) {
			flush()
			cur = ifBlock{kw: firstField(l)}
			if cur.kw == "iface" {
				f := strings.Fields(l)
				if len(f) >= 3 {
					cur.iface, cur.inet = f[1], f[2]
				}
				if len(f) >= 4 {
					cur.meth = f[3]
				}
			}
		}
		cur.lines = append(cur.lines, l)
	}
	flush()
	return blocks
}

func joinBlocks(bs []ifBlock) string {
	var sb strings.Builder
	for _, b := range bs {
		for _, l := range b.lines {
			sb.WriteString(l)
		}
	}
	return sb.String()
}

// allowedIfaceAttrs are the attributes of the converted stanza the verb
// accepts. Anything else (a bond, a VLAN, pre-up and post-up lines, a
// VLAN-aware bridge) is a shape it will not touch.
var allowedIfaceAttrs = map[string]bool{
	"address": true, "netmask": true, "gateway": true,
	"bridge-ports": true, "bridge-stp": true, "bridge-fd": true, "mtu": true,
}

// ifaceShape is a supported stanza, located.
type ifaceShape struct {
	block int
	meth  string
}

// analyzeInterfaces locates iface's stanza and refuses every shape the verb
// does not support (spec-r2 §3.4 and the Chair's list).
func analyzeInterfaces(text, iface string) (ifaceShape, error) {
	blocks := splitInterfaces(text)
	found, auto := -1, false
	for i, b := range blocks {
		switch {
		case b.kw == "auto" || strings.HasPrefix(b.kw, "allow-"):
			for _, n := range strings.Fields(b.lines[0])[1:] {
				if n == iface {
					auto = true
				}
			}
		case b.kw == "iface":
			if b.iface == iface && b.inet == "inet6" {
				return ifaceShape{}, fmt.Errorf("%s has an inet6 stanza: IPv6 is not supported", iface)
			}
			if strings.HasPrefix(b.iface, iface+":") {
				return ifaceShape{}, fmt.Errorf("%s has an alias stanza %s: aliases are not supported", iface, b.iface)
			}
			if b.iface == iface && b.inet == "inet" {
				if found >= 0 {
					return ifaceShape{}, fmt.Errorf("%s has more than one inet stanza", iface)
				}
				found = i
			}
		}
	}
	if found < 0 {
		return ifaceShape{}, fmt.Errorf("%s has no 'iface %s inet' stanza in the interfaces file", iface, iface)
	}
	if !auto {
		return ifaceShape{}, fmt.Errorf("%s has no 'auto %s' line: ifreload -a would not bring it up", iface, iface)
	}
	b := blocks[found]
	if b.meth != "static" && b.meth != "dhcp" {
		return ifaceShape{}, fmt.Errorf("%s is 'inet %s': only a static or a dhcp stanza is converted", iface, b.meth)
	}
	count := map[string]int{}
	for _, l := range b.lines[1:] {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k := firstField(t)
		if !allowedIfaceAttrs[k] {
			return ifaceShape{}, fmt.Errorf("%s has the attribute %q, which is outside what the verb converts (bridge-ports, bridge-stp, bridge-fd, mtu, address, netmask, gateway)", iface, k)
		}
		count[k]++
		if k == "address" || k == "gateway" || k == "netmask" {
			f := strings.Fields(t)
			if len(f) != 2 || !ipv4Value(f[1]) {
				return ifaceShape{}, fmt.Errorf("%s has a %s line that is not a single IPv4 value: %q", iface, k, t)
			}
		}
	}
	for _, k := range []string{"address", "gateway", "netmask"} {
		if count[k] > 1 {
			return ifaceShape{}, fmt.Errorf("%s has more than one %s line", iface, k)
		}
	}
	return ifaceShape{block: found, meth: b.meth}, nil
}

// CheckInterfacesShape is the Preflight's judgement of the stanza.
func CheckInterfacesShape(text, iface string) error {
	_, err := analyzeInterfaces(text, iface)
	return err
}

// ConvertInterfaces returns the interfaces file with iface's stanza as
// 'inet dhcp' and its address, netmask and gateway lines removed. Every other
// line of the file is untouched.
func ConvertInterfaces(text, iface string) (string, error) {
	sh, err := analyzeInterfaces(text, iface)
	if err != nil {
		return "", err
	}
	blocks := splitInterfaces(text)
	b := blocks[sh.block]
	var out []string
	for i, l := range b.lines {
		if i == 0 {
			f := strings.Fields(l)
			// Rebuild the iface line keeping its indentation and any
			// trailing words after the method.
			indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			rest := ""
			if len(f) > 4 {
				rest = " " + strings.Join(f[4:], " ")
			}
			out = append(out, indent+"iface "+iface+" inet dhcp"+rest+"\n")
			continue
		}
		switch firstField(l) {
		case "address", "netmask", "gateway":
			continue
		}
		out = append(out, l)
	}
	blocks[sh.block].lines = out
	return joinBlocks(blocks), nil
}

// StanzaIsDHCP is e1's first half: iface has exactly one 'inet dhcp' stanza
// holding no address, netmask or gateway line.
func StanzaIsDHCP(text, iface string) bool {
	sh, err := analyzeInterfaces(text, iface)
	if err != nil || sh.meth != "dhcp" {
		return false
	}
	for _, l := range splitInterfaces(text)[sh.block].lines[1:] {
		switch firstField(l) {
		case "address", "netmask", "gateway":
			return false
		}
	}
	return true
}

// OtherStanzasEqual is e1's second half: every block of the file except
// iface's 'iface' stanza is identical in a and b.
func OtherStanzasEqual(a, b, iface string) bool {
	return withoutIface(a, iface) == withoutIface(b, iface)
}

func withoutIface(text, iface string) string {
	var keep []ifBlock
	for _, bl := range splitInterfaces(text) {
		if bl.kw == "iface" && bl.iface == iface && bl.inet == "inet" {
			continue
		}
		keep = append(keep, bl)
	}
	return joinBlocks(keep)
}

// ---- dhclient lease file ---------------------------------------------------

// Lease is the newest lease block for one interface.
type Lease struct {
	Iface  string
	Fixed  string
	Expire time.Time
	Never  bool
	Server string
}

var (
	leaseBlockRe  = regexp.MustCompile(`(?s)lease\s*\{(.*?)\n\}`)
	leaseIfaceRe  = regexp.MustCompile(`(?m)^\s*interface\s+"([^"]*)";`)
	leaseFixedRe  = regexp.MustCompile(`(?m)^\s*fixed-address\s+([0-9.]+);`)
	leaseExpireRe = regexp.MustCompile(`(?m)^\s*expire\s+(?:\d\s+)?(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d);`)
	leaseNeverRe  = regexp.MustCompile(`(?m)^\s*expire\s+never;`)
	leaseServerRe = regexp.MustCompile(`(?m)^\s*option\s+dhcp-server-identifier\s+([0-9.]+);`)
)

// ParseLatestLease returns the LAST lease block of iface in a dhclient lease
// file (the file is appended to, so the last block is the newest).
func ParseLatestLease(text, iface string) (Lease, bool) {
	var best Lease
	ok := false
	for _, m := range leaseBlockRe.FindAllStringSubmatch(text, -1) {
		body := m[1]
		im := leaseIfaceRe.FindStringSubmatch(body)
		if im == nil || im[1] != iface {
			continue
		}
		l := Lease{Iface: iface}
		if f := leaseFixedRe.FindStringSubmatch(body); f != nil {
			l.Fixed = f[1]
		}
		if s := leaseServerRe.FindStringSubmatch(body); s != nil {
			l.Server = s[1]
		}
		if leaseNeverRe.MatchString(body) {
			l.Never = true
		} else if e := leaseExpireRe.FindStringSubmatch(body); e != nil {
			if t, err := time.ParseInLocation("2006/01/02 15:04:05", e[1], time.UTC); err == nil {
				l.Expire = t
			}
		}
		best, ok = l, true
	}
	return best, ok
}

// Current reports whether the lease is unexpired at nodeNow (the NODE's clock).
func (l Lease) Current(nodeNow time.Time) bool {
	return l.Never || (!l.Expire.IsZero() && l.Expire.After(nodeNow))
}

// ---- the running client ----------------------------------------------------

// ClientArgvOK is F2: the argv is exactly the ifupdown2 form for iface and
// nothing else, so the config e4 checks is the config the client reads. A
// '-cf', a '-sf', another pid or lease path, an extra flag: all false.
func ClientArgvOK(args []string, iface string, p DHCPPaths) bool {
	want := []string{"-pf", p.PidDir + "/dhclient." + iface + ".pid", "-lf", p.LeaseDir + "/dhclient." + iface + ".leases", iface}
	if len(args) != 1+len(want) || (args[0] != "/sbin/dhclient" && args[0] != "/usr/sbin/dhclient") {
		return false
	}
	for i, w := range want {
		if args[1+i] != w {
			return false
		}
	}
	return true
}

// ---- corosync.conf ---------------------------------------------------------

// CorosyncRings returns every ring<N>_addr of the nodelist entry that is this
// node (its name: matches one of names, case-insensitively), and whether a
// corosync nodelist exists at all.
func CorosyncRings(text string, names ...string) (rings []string, clustered bool) {
	depth, inNodelist, inNode := 0, false, false
	var nodeName string
	var addrs []string
	for _, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(raw)
		if i := strings.Index(l, "#"); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		switch {
		case l == "":
		case strings.HasSuffix(l, "{"):
			sec := strings.TrimSpace(strings.TrimSuffix(l, "{"))
			if depth == 0 && sec == "nodelist" {
				inNodelist, clustered = true, true
			}
			if depth == 1 && inNodelist && sec == "node" {
				inNode, nodeName, addrs = true, "", nil
			}
			depth++
		case l == "}":
			depth--
			if depth == 1 && inNode {
				for _, n := range names {
					if strings.EqualFold(n, nodeName) {
						rings = append(rings, addrs...)
						break
					}
				}
				inNode = false
			}
			if depth == 0 {
				inNodelist = false
			}
		case inNode && depth == 2:
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if k == "name" {
				nodeName = v
			} else if strings.HasPrefix(k, "ring") && strings.HasSuffix(k, "_addr") {
				addrs = append(addrs, v)
			}
		}
	}
	return rings, clustered
}

// RingsOnIface reports which of rings sit on one of ifaceAddrs. A literal IP
// is compared directly; a name must be in resolved (name -> addresses).
func RingsOnIface(rings, ifaceAddrs []string, resolved map[string][]string) []string {
	on := map[string]bool{}
	for _, a := range ifaceAddrs {
		on[a] = true
	}
	var hit []string
	for _, r := range rings {
		addrs := []string{r}
		if _, err := netip.ParseAddr(r); err != nil {
			addrs = resolved[r]
		}
		for _, a := range addrs {
			if on[a] {
				hit = append(hit, r)
				break
			}
		}
	}
	return hit
}

// NonLiteralRings are the ring addresses that are names, not IPs.
func NonLiteralRings(rings []string) []string {
	var out []string
	for _, r := range rings {
		if _, err := netip.ParseAddr(r); err != nil {
			out = append(out, r)
		}
	}
	return out
}

// ---- /etc/hosts and getent --------------------------------------------------

// OwnHostsLines are the /etc/hosts lines that carry one of names as a host or
// alias, as their addresses.
func OwnHostsAddrs(hosts string, names ...string) []string {
	var addrs []string
	for _, raw := range strings.Split(hosts, "\n") {
		if i := strings.Index(raw, "#"); i >= 0 {
			raw = raw[:i]
		}
		f := strings.Fields(raw)
		if len(f) < 2 {
			continue
		}
		if hasAnyName(f[1:], names) {
			addrs = append(addrs, f[0])
		}
	}
	return addrs
}

func hasAnyName(hosts, names []string) bool {
	for _, h := range hosts {
		for _, n := range names {
			if strings.EqualFold(h, n) {
				return true
			}
		}
	}
	return false
}

// Loopback reports whether addr is a loopback address.
func Loopback(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err != nil || a.IsLoopback()
}

// IfaceIPv4s are the IPv4 addresses `ip -4 -o addr show dev X` lists.
func IfaceIPv4s(out string) []string {
	var addrs []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		for i, w := range f {
			if w == "inet" && i+1 < len(f) {
				a, _, _ := strings.Cut(f[i+1], "/")
				addrs = append(addrs, a)
			}
		}
	}
	return addrs
}

// ---- the node's sectioned facts ---------------------------------------------

// Section is one probe of the facts command: its output (stderr merged in,
// never discarded) and the exit status recorded beside it.
type Section struct {
	Body    string
	RC      int
	Present bool // the section was printed at all
}

// OK reports a probe that ran and exited 0.
func (s Section) OK() bool { return s.Present && s.RC == 0 }

// Text is the body without its trailing newlines.
func (s Section) Text() string { return strings.TrimRight(s.Body, "\n") }

var endRe = regexp.MustCompile(`^@@end (\S+) rc=(-?\d+)$`)

// ParseSections reads the facts command's output. A section whose end marker
// is missing is not Present: a truncated answer reads as an unread probe,
// never as an empty one.
func ParseSections(out string) map[string]Section {
	secs := map[string]Section{}
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		name, ok := strings.CutPrefix(lines[i], "@@begin ")
		if !ok {
			continue
		}
		var body []string
		j := i + 1
		for ; j < len(lines); j++ {
			if m := endRe.FindStringSubmatch(lines[j]); m != nil && m[1] == name {
				rc, _ := strconv.Atoi(m[2])
				b := strings.Join(body, "\n")
				// The producer prints a newline before the end marker; the
				// body keeps the command's own trailing newline, if any.
				secs[name] = Section{Body: b, RC: rc, Present: true}
				break
			}
			body = append(body, lines[j])
		}
		i = j
	}
	return secs
}

// ipv4Value reports whether s is an IPv4 address, optionally with a /prefix
// (the forms of an address, netmask or gateway line).
func ipv4Value(s string) bool {
	host, _, _ := strings.Cut(s, "/")
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4()
}
