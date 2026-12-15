package idempotent

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestInterfaces_ShapeAllowList(t *testing.T) {
	ok := map[string]string{
		"static bridge": tIfs0,
		"source line, sub-interface stanzas elsewhere": "source /etc/network/interfaces.d/*\n" + tIfs0 + "\nauto vmbr0.20\niface vmbr0.20 inet static\n\taddress 10.20.20.2/24\n",
		"already dhcp": strings.Replace(strings.Replace(tIfs0, "inet static", "inet dhcp", 1), "\taddress 10.20.246.50/24\n\tgateway 10.20.246.1\n", "", 1),
		"mtu":          strings.Replace(tIfs0, "bridge-fd 0\n", "bridge-fd 0\n\tmtu 9000\n", 1),
	}
	for name, txt := range ok {
		if err := CheckInterfacesShape(txt, tIface); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	bad := map[string]string{
		"vlan-aware":       strings.Replace(tIfs0, "bridge-fd 0\n", "bridge-fd 0\n\tbridge-vlan-aware yes\n", 1),
		"post-up":          strings.Replace(tIfs0, "bridge-fd 0\n", "bridge-fd 0\n\tpost-up ip link set x up\n", 1),
		"up line":          strings.Replace(tIfs0, "bridge-fd 0\n", "bridge-fd 0\n\tup echo hi\n", 1),
		"ipv6":             tIfs0 + "\niface vmbr0 inet6 static\n\taddress fd00::1/64\n",
		"two addresses":    strings.Replace(tIfs0, "\tgateway", "\taddress 10.9.9.9/24\n\tgateway", 1),
		"absent":           "auto lo\niface lo inet loopback\n",
		"two stanzas":      tIfs0 + "\niface vmbr0 inet static\n\taddress 10.1.1.1/24\n",
		"bond":             strings.Replace(tIfs0, "iface vmbr0 inet static", "iface vmbr0 inet manual\n\tbond-slaves a b\niface vmbr0 inet static", 1),
		"unknown option":   strings.Replace(tIfs0, "bridge-fd 0\n", "bridge-fd 0\n\tdns-nameservers 1.1.1.1\n", 1),
		"address hostname": strings.Replace(tIfs0, "10.20.246.50/24", "example.com", 1),
		"gateway junk":     strings.Replace(tIfs0, "gateway 10.20.246.1", "gateway 10.20.246.1 metric 5", 1),
		"command in line":  strings.Replace(tIfs0, "address 10.20.246.50/24", "address 10.20.246.50/24; reboot", 1),
	}
	for name, txt := range bad {
		if err := CheckInterfacesShape(txt, tIface); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestInterfaces_ConvertKeepsEverythingElseByteForByte(t *testing.T) {
	two := tIfs0 + "\nauto vmbr1\niface vmbr1 inet static\n\taddress 192.168.1.2/24\n\tbridge-ports none\n\n# trailing comment\n"
	got, err := ConvertInterfaces(two, tIface)
	if err != nil {
		t.Fatal(err)
	}
	if !StanzaIsDHCP(got, tIface) || StanzaIsDHCP(two, tIface) {
		t.Errorf("converted:\n%s", got)
	}
	if !OtherStanzasEqual(two, got, tIface) {
		t.Error("the other stanzas changed")
	}
	for _, w := range []string{"10.20.246.50", "gateway"} {
		if strings.Contains(got, w) {
			t.Errorf("%q survived in the converted stanza:\n%s", w, got)
		}
	}
	for _, w := range []string{"bridge-ports nic0", "bridge-stp off", "bridge-fd 0", "auto vmbr0", "# trailing comment", "192.168.1.2/24"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q lost:\n%s", w, got)
		}
	}
	// the converted text is itself accepted, idempotently
	again, err := ConvertInterfaces(got, tIface)
	if err != nil || again != got {
		t.Errorf("not idempotent: %v", err)
	}
	// OtherStanzasEqual notices a change elsewhere and ignores the target
	other := strings.Replace(got, "192.168.1.2/24", "192.168.1.3/24", 1)
	if OtherStanzasEqual(got, other, tIface) {
		t.Error("a change to another stanza was not noticed")
	}
	if one, _ := ConvertInterfaces(tIfs0, tIface); !OtherStanzasEqual(tIfs0, one, tIface) {
		t.Error("the target's own change counted as another stanza's")
	}
}

func lease(iface, fixed, expire string, extra string) string {
	return "lease {\n  interface \"" + iface + "\";\n  fixed-address " + fixed + ";\n  option dhcp-server-identifier 10.20.246.1;\n  option domain-name \"lab.example\";\n" + extra + "  expire " + expire + ";\n}\n"
}

func TestLease_NewestBlockOfThisInterfaceAndTheNodesClock(t *testing.T) {
	txt := lease("vmbr0", "10.0.0.1", "3 2026/12/16 10:00:00", "") + lease("eth9", "10.9.9.9", "3 2026/12/16 10:00:00", "") + lease("vmbr0", "10.0.0.2", "3 2026/12/16 10:00:00", "")
	l, ok := ParseLatestLease(txt, "vmbr0")
	if !ok || l.Fixed != "10.0.0.2" || l.Server != "10.20.246.1" {
		t.Fatalf("lease %+v ok %t", l, ok)
	}
	if _, ok := ParseLatestLease(txt, "vmbr7"); ok {
		t.Error("a lease for another interface found")
	}
	before, after := time.Date(2026, 12, 16, 9, 59, 59, 0, time.UTC), time.Date(2026, 12, 16, 10, 0, 1, 0, time.UTC)
	if !l.Current(before) || l.Current(after) || l.Current(l.Expire) {
		t.Error("Current at the boundary")
	}
	nl, _ := ParseLatestLease(lease("vmbr0", "10.0.0.3", "never", ""), "vmbr0")
	if !nl.Never || !nl.Current(after) {
		t.Errorf("never: %+v", nl)
	}
	if z, ok := ParseLatestLease(lease("vmbr0", "10.0.0.3", "garbage", ""), "vmbr0"); !ok || z.Current(before) {
		t.Errorf("an unparseable expiry must not count as current: %+v", z)
	}
}

func TestCorosyncRingsAndPlacement(t *testing.T) {
	conf := "totem {\n  version: 2\n}\nnodelist {\n  node {\n    name: qemu-dev-pve\n    nodeid: 1\n    ring0_addr: 10.20.246.50\n    ring1_addr: ring1.example\n  }\n  node {\n    name: peer\n    nodeid: 2\n    ring0_addr: 10.20.246.51\n  }\n}\n"
	rings, clustered := CorosyncRings(conf, "qemu-dev-pve", nodeFQDN)
	if !clustered || !slices.Equal(rings, []string{"10.20.246.50", "ring1.example"}) {
		t.Errorf("rings %v clustered %t", rings, clustered)
	}
	if r, c := CorosyncRings(conf, "other"); c != true || len(r) != 0 {
		t.Errorf("a node that is not in the list: %v %t", r, c)
	}
	if _, c := CorosyncRings("totem {\n}\n", "x"); c {
		t.Error("no nodelist read as clustered")
	}
	if got := NonLiteralRings(rings); !slices.Equal(got, []string{"ring1.example"}) {
		t.Errorf("NonLiteralRings %v", got)
	}
	on := RingsOnIface(rings, []string{"10.20.246.50"}, map[string][]string{"ring1.example": {"192.0.2.1"}})
	if !slices.Equal(on, []string{"10.20.246.50"}) {
		t.Errorf("on iface %v", on)
	}
	on = RingsOnIface(rings, []string{"10.20.246.50"}, map[string][]string{"ring1.example": {"10.20.246.50"}})
	if len(on) != 2 {
		t.Errorf("a named ring that resolves onto the interface: %v", on)
	}
	if on := RingsOnIface(rings, []string{"10.99.0.1"}, nil); len(on) != 0 {
		t.Errorf("rings elsewhere: %v", on)
	}
}

func TestHostsAndAddressParsers(t *testing.T) {
	h := "127.0.0.1 localhost\n10.0.0.1 xqemu-dev-pve\n10.0.0.2 qemu-dev-pve-old\n10.0.0.3 qemu-dev-pve.lab.quantum.com qemu-dev-pve # me\n#10.0.0.4 qemu-dev-pve\n"
	if got := OwnHostsAddrs(h, nodeFQDN, nodeShort); !slices.Equal(got, []string{"10.0.0.3"}) {
		t.Errorf("OwnHostsAddrs %v", got)
	}
	if got := OwnHostsAddrs("1.1.1.1 a\n2.2.2.2 qemu-dev-pve\n3.3.3.3 qemu-dev-pve\n", nodeShort); !slices.Equal(got, []string{"2.2.2.2", "3.3.3.3"}) {
		t.Errorf("two own lines: %v", got)
	}
	for _, a := range []string{"127.0.0.1", "127.1.2.3", "::1", ""} {
		if !Loopback(a) {
			t.Errorf("%q not loopback", a)
		}
	}
	if Loopback("10.0.0.1") || Loopback("192.168.1.1") {
		t.Error("a routable address is loopback")
	}
	if got := IfaceIPv4s("2: vmbr0    inet 10.0.0.5/24 brd 10.0.0.255 scope global vmbr0\n2: vmbr0    inet 10.0.0.6/24 scope global secondary vmbr0"); !slices.Equal(got, []string{"10.0.0.5", "10.0.0.6"}) {
		t.Errorf("IfaceIPv4s %v", got)
	}
}

func TestSections_TruncationIsUnreadNotEmpty(t *testing.T) {
	out := "@@begin a\nx\n@@end a rc=0\n@@begin b\npartial"
	s := ParseSections(out)
	if !s["a"].OK() || s["b"].Present {
		t.Errorf("a=%+v b=%+v", s["a"], s["b"])
	}
	if s := ParseSections("@@begin a\n\n@@end a rc=3\n"); s["a"].OK() || !s["a"].Present || s["a"].RC != 3 {
		t.Errorf("failed probe %+v", s["a"])
	}
	// a body that mimics a marker does not end the section early
	if s := ParseSections("@@begin a\n@@end b rc=0\nz\n@@end a rc=0\n"); !strings.Contains(s["a"].Body, "z") {
		t.Errorf("marker spoofing: %+v", s["a"])
	}
}
