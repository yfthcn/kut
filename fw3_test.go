package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Sunucu kipi ve sunucuda yayınlanan (DNAT'lı, ör. Docker) servisler.
func TestFirewallServerModes(t *testing.T) {
	s := testApp(t).srv
	s.Settings = &Settings{DNS: "1.1.1.1", Keepalive: 25, BlockPrivate: true}
	now := time.Now()
	peers := []Peer{
		{ID: "h", Name: "h", IP: "10.77.0.2", Enabled: true, Policies: []string{"ph"}},
		{ID: "l", Name: "l", IP: "10.77.0.3", Enabled: true, Policies: []string{"pl"}},
		{ID: "u", Name: "u", IP: "10.77.0.4", Enabled: true},
		{ID: "b", Name: "b", IP: "10.77.0.5", Enabled: true, Policies: []string{"pl", "ph"}}, // biri host: host
		{ID: "off", Name: "off", IP: "10.77.0.6", Enabled: false},
	}
	pols := []Policy{
		{ID: "ph", Name: "H", Server: "host", Rules: []Rule{
			{Target: "server", Proto: "tcp", Ports: "22"},
			{Target: "select", Devices: []string{"l"}, Proto: "tcp", Ports: "80"},
		}},
		{ID: "pl", Name: "L", Server: "listed", Rules: []Rule{
			{Target: "server", Proto: "tcp", Ports: "443,8000-8100"},
			{Target: "server", Proto: "udp"},
		}},
	}
	txt := fwText(desiredFirewall(s, peers, pols, 5000, now))
	must := []string{
		"-A KUT-IN -s 10.77.0.2/32 -p tcp --dport 5000 -j ACCEPT", // host: panel açık
		"-A KUT-IN -s 10.77.0.4/32 -p tcp --dport 5000 -j ACCEPT", // profilsiz: panel açık
		"-A KUT-IN -s 10.77.0.5/32 -p tcp --dport 5000 -j ACCEPT",
		"-A KUT-IN -s 10.77.0.3/32 -j DROP",                                        // listed: gerisi düşer
		"-A KUT-IN -s 10.77.0.3/32 -p tcp --dport 443 -j ACCEPT",                   // listed: listedeki port
		"-A KUT-PEERS -s 10.77.0.2/32 -d 10.77.0.3/32 -p tcp --dport 80 -j ACCEPT", // host kipi cihazlar arasını açmaz, kural açar
		"-A KUT-SVC -s 10.77.0.2/32 -j ACCEPT",                                     // host: yayınlanan her servis
		"-A KUT-SVC -s 10.77.0.4/32 -j ACCEPT",                                     // profilsiz: host gibi
		"-A KUT-SVC -s 10.77.0.5/32 -j ACCEPT",
		"-A KUT-SVC -s 10.77.0.3/32 -p tcp -m conntrack --ctorigdstport 443 -j ACCEPT", // listed: yalnızca izinli port
		"-A KUT-SVC -s 10.77.0.3/32 -p tcp -m conntrack --ctorigdstport 8000:8100 -j ACCEPT",
		"-A KUT-SVC -s 10.77.0.3/32 -p udp -j ACCEPT",
	}
	for _, m := range must {
		if !strings.Contains(txt, m+"\n") && !strings.HasSuffix(txt, m) {
			t.Errorf("eksik: %s", m)
		}
	}
	never := []string{
		"-A KUT-IN -s 10.77.0.2/32 -j DROP", // host kipinde sunucu tarafını ufw belirler
		"-A KUT-IN -s 10.77.0.5/32 -j DROP",
		"-A KUT-IN -s 10.77.0.2/32 -p tcp --dport 22 -j ACCEPT", // host kipinde sunucu kuralı ufw'yi atlamaz
		"-A KUT-IN -s 10.77.0.3/32 -p tcp --dport 5000",         // listed: panel açıkça verilmedikçe kapalı
		"-A KUT-SVC -s 10.77.0.3/32 -j ACCEPT",
		"10.77.0.6/32",
	}
	for _, n := range never {
		if strings.Contains(txt, n) {
			t.Errorf("olmamalı: %s", n)
		}
	}
}

// İskelet, DNAT'lı (sunucunun VPN adresine gelip başka bir yere çevrilen) trafiği KUT-INET'ten önce KUT-SVC'ye
// gönderir; IPv6'da sunucunun ULA adresiyle.
func TestSkeletonServiceJump(t *testing.T) {
	for _, c := range []struct{ sub, sip string }{{"10.77.0.0/24", "10.77.0.1"}, {"fd12:3456:789a::/64", "fd12:3456:789a::1"}} {
		sk := skelGroup(skeleton("wg0", c.sub, ""), "filter", "FORWARD")
		var lines []string
		for _, r := range sk {
			lines = append(lines, strings.Join(stripTag(r), " "))
		}
		want := "-i wg0 -m conntrack --ctstate DNAT --ctorigdst " + c.sip + " -j KUT-SVC"
		i := slices.Index(lines, want)
		j := slices.Index(lines, "-i wg0 -j KUT-INET")
		k := slices.Index(lines, "-i wg0 -o wg0 -j DROP")
		if i < 0 || j < 0 || k < 0 || i > j || i < k {
			t.Errorf("%s: KUT-SVC atlaması cihazlar arası DROP'tan sonra, KUT-INET'ten önce olmalı:\n%s", c.sub, strings.Join(lines, "\n"))
		}
	}
	if !slices.Contains(filterChains, chainSvc) {
		t.Error("KUT-SVC kancalarda ve kaldırmada da yönetilmeli")
	}
}

// Listed kipte KUT-SVC eşleşmeyen yayınlanan servisi düşürür; yoksa trafik KUT-INET'e geçer ve özel ağ engeli
// (BlockPrivate) kapalıyken internet çıkışlı cihaz listede olmayan servise ulaşırdı. Host ve profilsiz cihazda
// DROP yok (her yayınlanan port açık). Kural cihazın kendi izinlerinden sonra gelir; IPv6'da da.
func TestServiceDropListedOnly(t *testing.T) {
	s := testApp(t).srv
	s.Settings = &Settings{DNS: "1.1.1.1", Keepalive: 25, BlockPrivate: false}
	peers := []Peer{
		{ID: "l", Name: "l", IP: "10.77.0.3", Enabled: true, Internet: true, Policies: []string{"pl"}},
		{ID: "h", Name: "h", IP: "10.77.0.2", Enabled: true, Internet: true, Policies: []string{"ph"}},
		{ID: "u", Name: "u", IP: "10.77.0.4", Enabled: true, Internet: true},
		{ID: "e", Name: "e", IP: "10.77.0.5", Enabled: true, Policies: []string{"pe"}}, // kuralsız listed
	}
	pols := []Policy{
		{ID: "pl", Name: "L", Server: "listed", Rules: []Rule{{Target: "server", Proto: "tcp", Ports: "8080"}}},
		{ID: "ph", Name: "H", Server: "host"},
		{ID: "pe", Name: "E", Server: "listed"},
	}
	svc := func(f fwSet) []string {
		var out []string
		for _, r := range f.Svc {
			out = append(out, untag(strings.Join(r, " ")))
		}
		return out
	}
	got := svc(desiredFirewall(s, peers, pols, 5000, time.Now()))
	want := []string{
		"-A KUT-SVC -s 10.77.0.3/32 -p tcp -m conntrack --ctorigdstport 8080 -j ACCEPT",
		"-A KUT-SVC -s 10.77.0.3/32 -j DROP",
		"-A KUT-SVC -s 10.77.0.2/32 -j ACCEPT",
		"-A KUT-SVC -s 10.77.0.4/32 -j ACCEPT",
		"-A KUT-SVC -s 10.77.0.5/32 -j DROP",
	}
	if !slices.Equal(got, want) {
		t.Errorf("KUT-SVC\n got %q\nwant %q", got, want)
	}
	var tags []string
	for _, r := range desiredFirewall(s, peers, pols, 5000, time.Now()).Svc {
		tags = append(tags, strings.Join(r, " "))
	}
	if !strings.Contains(strings.Join(tags, "\n"), "kut:svc-drop:10.77.0.3") {
		t.Errorf("DROP kuralı kut:svc-drop:<ip> etiketi taşımalı: %q", tags)
	}
	// açıklayıcı aynı sonucu verir: izinsiz yayınlanan port kapalı, izinli açık
	for port, want := range map[int]string{8081: "deny", 8080: "allow"} {
		if v := evalReach("en", peers, pols, peers[0], "server", "tcp", port, 5000, false, time.Now()); v.Result != want {
			t.Errorf("açıklayıcı l → sunucu:%d: %s, beklenen %s", port, v.Result, want)
		}
	}
	s6 := v6Server(t)
	s6.Settings.BlockPrivate = false
	got6 := strings.Join(svc(desiredFirewall6(s6, peers, pols, time.Now(), true)), "\n")
	if n := strings.Count(got6, "-j DROP"); n != 2 {
		t.Errorf("IPv6 KUT-SVC'de listed cihaz başına bir DROP beklenir (%d):\n%s", n, got6)
	}
}

// Listed cihazın internet izni, sunucunun başka bir adresinde yayınlanan servisi (DNAT) açmaz: KUT-INET'te kabulden
// önce DNAT'lı trafik düşer. Host kipi ve profilsiz cihazda, internetsiz cihazda bu kural yoktur. IPv4 ve IPv6.
func TestInetDropsDNATForListed(t *testing.T) {
	s := v6Server(t)
	s.Settings.BlockPrivate = false
	peers := []Peer{
		{ID: "l", Name: "l", IP: "10.77.0.3", Enabled: true, Internet: true, Policies: []string{"pl"}},
		{ID: "h", Name: "h", IP: "10.77.0.2", Enabled: true, Internet: true, Policies: []string{"ph"}},
		{ID: "u", Name: "u", IP: "10.77.0.4", Enabled: true, Internet: true},
		{ID: "e", Name: "e", IP: "10.77.0.5", Enabled: true, Policies: []string{"pl"}},
	}
	pols := []Policy{{ID: "pl", Name: "L", Server: "listed"}, {ID: "ph", Name: "H", Server: "host"}}
	inet := func(f fwSet) (out []string) {
		for _, r := range f.Inet {
			out = append(out, strings.Join(r, " "))
		}
		return out
	}
	got := inet(desiredFirewall(s, peers, pols, 5000, time.Now()))
	want := []string{
		"-A KUT-INET -s 10.77.0.3/32 -m conntrack --ctstate DNAT -m comment --comment kut:inet-dnat-drop:10.77.0.3 -j DROP",
		"-A KUT-INET -s 10.77.0.3/32 -m comment --comment kut:inet:10.77.0.3 -j ACCEPT",
		"-A KUT-INET -s 10.77.0.2/32 -m comment --comment kut:inet:10.77.0.2 -j ACCEPT",
		"-A KUT-INET -s 10.77.0.4/32 -m comment --comment kut:inet:10.77.0.4 -j ACCEPT",
	}
	if !slices.Equal(got, want) {
		t.Errorf("KUT-INET\n got %q\nwant %q", got, want)
	}
	got6 := inet(desiredFirewall6(s, peers, pols, time.Now(), true))
	if len(got6) != 4 || got6[0] != "-A KUT-INET -s fdaa:bbbb:cccc::3/128 -m conntrack --ctstate DNAT -m comment --comment kut:inet-dnat-drop:fdaa:bbbb:cccc::3 -j DROP" {
		t.Errorf("IPv6 KUT-INET: %q", got6)
	}
	a := testApp(t)
	a.srv = s
	seen := map[string]bool{}
	for _, r := range a.fwRules(s, peers, pols, time.Now()) {
		if r.Kind == "inet-dnat-drop" {
			seen[r.Family] = r.DeviceID == "l" && r.Action == "DROP"
		}
	}
	if !seen["ipv4"] || !seen["ipv6"] {
		t.Errorf("Sunucu sayfasında kural görünmeli: %v", seen)
	}
	for _, l := range []string{"en", "tr"} {
		if !hasKey("serverui.fw.kind.inet-dnat-drop") || T(l, "serverui.fw.kind.inet-dnat-drop", nil) == "serverui.fw.kind.inet-dnat-drop" {
			t.Errorf("%s: kural türünün metni yok", l)
		}
	}
}
