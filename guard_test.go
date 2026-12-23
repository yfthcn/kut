package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	guard4 = `-d 10.77.0.1/32 ! -i wg0 -p tcp --dport 5000 -m addrtype ! --src-type LOCAL -m comment --comment kut:skel:in-panel -j DROP`
	guard6 = `-d fdaa:bbbb:cccc::1/128 ! -i wg0 -p tcp --dport 5000 -m addrtype ! --src-type LOCAL -m comment --comment kut:skel:in-panel -j DROP`
)

// Panel koruması yalnızca panel sunucunun VPN adresinde dinlerken ve o adresin ailesinde yazılır; KUT-IN atlamasından
// hemen sonra durur (host'un kabul kurallarından önce).
func TestPanelGuardFollowsListen(t *testing.T) {
	const v4, v6 = "10.77.0.0/24", "fdaa:bbbb:cccc::/64"
	for _, c := range []struct{ sub, listen, want string }{
		{v4, "10.77.0.1:5000", guard4},
		{v4, "10.77.0.1:8443", strings.Replace(guard4, "5000", "8443", 1)},
		{v4, "[::ffff:10.77.0.1]:5000", guard4},
		{v6, "[fdaa:bbbb:cccc::1]:5000", guard6},
		{v6, "10.77.0.1:5000", ""},
		{v4, "[fdaa:bbbb:cccc::1]:5000", ""},
		{v4, "127.0.0.1:5000", ""}, {v4, "0.0.0.0:5000", ""}, {v4, ":5000", ""}, {v4, "192.0.2.1:5000", ""},
		{v4, "10.77.0.2:5000", ""}, {v4, "10.77.0.1:0", ""}, {v4, "", ""},
	} {
		in := skelGroup(skeleton("wg0", c.sub, c.listen), "filter", "INPUT")
		got := ""
		if len(in) == 2 {
			got = strings.Join(in[1], " ")
		}
		if got != c.want || len(in) == 0 || ruleTag(in[0]) != "kut:skel:in" {
			t.Errorf("%s dinleme %q: INPUT %q, koruma %q beklenir", c.sub, c.listen, in, c.want)
		}
	}
}

// Sunucu sayfasında koruma kuralı görünür ve iki dilde de adı vardır.
func TestPanelGuardShownOnServerPage(t *testing.T) {
	a := testApp(t)
	a.srv = v6Server(t)
	a.listen = "10.77.0.1:5000"
	var raws []string
	for _, r := range a.fwRules(a.srv, nil, nil, time.Now()) {
		if r.Tag == "kut:skel:in-panel" {
			raws = append(raws, r.Raw)
		}
	}
	if want := `iptables -A INPUT ` + strings.Replace(guard4, "kut:skel:in-panel", `"kut:skel:in-panel"`, 1); !slices.Equal(raws, []string{want}) {
		t.Errorf("sayfadaki koruma: %q, beklenen %q", raws, want)
	}
	for _, lang := range []string{"tr", "en"} { // arayüz sabit kuralın adını etiketinden bulur
		if s := T(lang, "serverui.fw.skel.in-panel", nil); strings.Contains(s, "serverui.") {
			t.Errorf("%s: kuralın adı yok: %q", lang, s)
		}
	}
}

// 0.17.1'den geçiş, port ve ağ değişimi, panelin başka adrese alınması: eski koruma kalmaz, öbür kurallar hiçbir
// adımda eksilmez.
func TestPanelGuardReplacesStale(t *testing.T) {
	sim := &simIpt{chains: map[string][]string{"filter INPUT": {"-p tcp --dport 22 -j ACCEPT"}}}
	for _, c := range append(slices.Clone(filterChains), "FORWARD") {
		sim.chains["filter "+c] = nil
	}
	sim.chains["nat "+chainNat], sim.chains["nat POSTROUTING"] = nil, nil
	sim.check = func(string) {}
	sync := func(sub, listen string) {
		t.Helper()
		if err := ensureSkeletonF(sim.fn, skeleton("wg0", sub, listen)); err != nil {
			t.Fatal(err)
		}
	}
	guards := func() (g []string) {
		for _, r := range sim.chains["filter INPUT"] {
			if strings.Contains(r, "kut:skel:in-panel") {
				g = append(g, r)
			}
		}
		return g
	}
	sync("10.77.0.0/24", "") // 0.17.1'in iskeleti
	base := map[string][]string{"filter INPUT": slices.Clone(sim.chains["filter INPUT"]), "filter FORWARD": slices.Clone(sim.chains["filter FORWARD"])}
	sim.check = func(op string) {
		for k, rs := range base {
			for _, r := range rs {
				if !slices.Contains(sim.chains[k], r) {
					t.Errorf("%s sonrası %s zincirinde eksik: %q", op, k, r)
				}
			}
		}
	}
	for _, c := range []struct {
		listen string
		want   []string
	}{
		{"10.77.0.1:5000", []string{guard4}},
		{"10.77.0.1:5000", []string{guard4}},
		{"10.77.0.1:8443", []string{strings.Replace(guard4, "5000", "8443", 1)}},
		{"127.0.0.1:5000", nil},
		{"10.77.0.1:5000", []string{guard4}},
	} {
		sync("10.77.0.0/24", c.listen)
		if g := guards(); !slices.Equal(g, c.want) {
			t.Errorf("dinleme %s: koruma %q, beklenen %q", c.listen, g, c.want)
		}
	}
	sim.check = func(string) {}
	sync("10.88.0.0/24", "10.88.0.1:5000")
	if g := guards(); !slices.Equal(g, []string{strings.Replace(guard4, "10.77", "10.88", 1)}) {
		t.Errorf("ağ değişince eski koruma kalmamalı: %q", g)
	}
	if !slices.Contains(sim.chains["filter INPUT"], "-p tcp --dport 22 -j ACCEPT") {
		t.Error("yabancı kural silinmemeli")
	}
}

// guardLab: gerçek WireGuard arayüzü (wg0) olan sunucu; lan0 arkasında VPN adresine rotası olan komşu ("ext"),
// docker0 köprüsünde kapsayıcı ("ctr") ve tünelden bağlı cihaz ("peer"). INPUT politikası ACCEPT (ufw kapalı).
func guardLab(t *testing.T) (map[string]int, string) {
	if out, err := exec.Command("ip", "link", "add", "wg0", "type", "wireguard").CombinedOutput(); err != nil {
		return nil, "wireguard arayüzü açılamadı: " + strings.TrimSpace(string(out))
	}
	pids := map[string]int{"ext": nsHost(t), "ctr": nsHost(t), "peer": nsHost(t), "srv": 0}
	key := func() (priv, pub string) {
		priv = strings.TrimSpace(sh(t, "wg genkey"))
		return priv, strings.TrimSpace(sh(t, "echo "+priv+" | wg pubkey"))
	}
	sPriv, sPub := key()
	pPriv, pPub := key()
	if t.Failed() {
		return nil, ""
	}
	sh(t, fmt.Sprintf(`set -e
ip link set lo up
sysctl -q -w net.ipv4.ip_forward=1
ip addr add 10.77.0.1/24 dev wg0; ip -6 addr add fdaa:bbbb:cccc::1/64 dev wg0 nodad
echo %[1]s | wg set wg0 listen-port 51820 private-key /dev/stdin peer %[3]s allowed-ips 10.77.0.2/32,fdaa:bbbb:cccc::2/128
ip link set wg0 up
ip link add lan0 type veth peer name eth0 netns %[4]d; ip addr add 192.0.2.1/24 dev lan0; ip -6 addr add 2001:db8::1/64 dev lan0 nodad; ip link set lan0 up
nsenter -t %[4]d -n sh -c 'ip addr add 192.0.2.2/24 dev eth0; ip -6 addr add 2001:db8::2/64 dev eth0 nodad; ip link set eth0 up; ip route add 10.77.0.1 via 192.0.2.1; ip -6 route add fdaa:bbbb:cccc::1 via 2001:db8::1'
ip link add docker0 type bridge; ip addr add 172.17.0.1/16 dev docker0; ip -6 addr add fd00:17::1/64 dev docker0 nodad; ip link set docker0 up
ip link add vctr type veth peer name eth0 netns %[5]d; ip link set vctr master docker0 up
nsenter -t %[5]d -n sh -c 'ip addr add 172.17.0.2/16 dev eth0; ip -6 addr add fd00:17::2/64 dev eth0 nodad; ip link set eth0 up; ip route add default via 172.17.0.1; ip -6 route add default via fd00:17::1'
ip link add wan0 type veth peer name eth0 netns %[6]d; ip addr add 198.51.100.1/24 dev wan0; ip link set wan0 up
nsenter -t %[6]d -n sh -c "ip addr add 198.51.100.2/24 dev eth0; ip link set eth0 up; ip link add wgp type wireguard
echo %[2]s | wg set wgp private-key /dev/stdin peer %[7]s endpoint 198.51.100.1:51820 allowed-ips 10.77.0.0/24,fdaa:bbbb:cccc::/64
ip addr add 10.77.0.2/32 dev wgp; ip -6 addr add fdaa:bbbb:cccc::2/128 dev wgp nodad; ip link set wgp up; ip route add 10.77.0.0/24 dev wgp; ip -6 route add fdaa:bbbb:cccc::/64 dev wgp"`,
		sPriv, pPriv, pPub, pids["ext"], pids["ctr"], pids["peer"], sPub))
	if t.Failed() {
		return nil, ""
	}
	return pids, ""
}

// Panel, güvenlik duvarı (ufw) kapalıyken bile yalnızca tünelden ve sunucunun kendisinden açılmalı.
func TestNetnsPanelGuard(t *testing.T) {
	needTrafficTools(t)
	for _, c := range []struct{ name, bin, ip, dial string }{
		{"IPv4", "iptables", "10.77.0.1", "TCP:10.77.0.1"},
		{"IPv6", "ip6tables", "fdaa:bbbb:cccc::1", "TCP6:[fdaa:bbbb:cccc::1]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var skip string
			inNetns(t, func() {
				if c.name == "IPv6" {
					if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil || !haveIP6Tables() {
						skip = "IPv6 yığını ya da ip6tables yok"
						return
					}
				}
				pids, why := guardLab(t)
				if pids == nil {
					skip = why
					return
				}
				// Panelin dinlediği gibi: yalnızca VPN adresine bağlı soket. 5001 aynı adresteki başka bir servistir.
				for _, port := range []string{"5000", "5001"} {
					ln, err := net.Listen("tcp", net.JoinHostPort(c.ip, port))
					if err != nil {
						t.Error(err)
						return
					}
					defer ln.Close()
					go func() {
						for {
							conn, err := ln.Accept()
							if err != nil {
								return
							}
							_, _ = io.WriteString(conn, "panel"+port)
							_ = conn.Close()
						}
					}()
				}
				reach := func(step, from string, port int, want bool) {
					t.Helper()
					out, _ := nsCmd(pids[from], "socat", "-u", fmt.Sprintf("%s:%d,connect-timeout=1", c.dial, port), "STDOUT").Output()
					if got := string(out) == "panel"+strconv.Itoa(port); got != want {
						t.Errorf("%s: %s → %d ulaştı=%v, beklenen %v\n%s", step, from, port, got, want, sh(t, c.bin+" -nvL INPUT"))
					}
				}
				rules := func() string { return sh(t, "iptables -S; iptables -t nat -S; ip6tables -S; ip6tables -t nat -S") }
				old := hostSetup6Fn
				hostSetup6Fn = func(Server) error { return nil }
				defer func() { hostSetup6Fn = old }()
				a := fwApp(t)
				a.srv = v6Server(t)
				a.v6Live.Store(true)
				a.peers = []Peer{{ID: "p", Name: "p", IP: "10.77.0.2", PublicKey: "P", Enabled: true}}
				sync := func(listen string) {
					t.Helper()
					a.listen = listen
					if err := a.syncFirewall(a.srv, a.peers, a.pol); err != nil {
						t.Error(err)
					}
					if st := a.fwVerify(a.srv, a.peers, a.pol); st.State != "ok" {
						t.Errorf("fwVerify: %+v\n%s", st, rules())
					}
				}
				listen := net.JoinHostPort(c.ip, "5000")

				sync("") // korumasız iskelet (0.17.1): komşu ve kapsayıcı panele ulaşıyor
				for _, from := range []string{"ext", "ctr", "peer", "srv"} {
					reach("korumasız", from, 5000, true)
				}
				closed := func(step string) {
					t.Helper()
					reach(step, "ext", 5000, false)
					reach(step, "ctr", 5000, false)
					reach(step, "peer", 5000, true)
					reach(step, "srv", 5000, true)
					reach(step, "ext", 5001, true)
				}
				sync(listen)
				closed("korumalı")

				// Silinen kural ve üste eklenen yabancı kabul kuralı: izleyicinin bir turu onarır.
				sh(t, fmt.Sprintf("%s -D INPUT 2 && %s -I INPUT 1 -p tcp --dport 5000 -j ACCEPT", c.bin, c.bin))
				reach("silinmiş", "ext", 5000, true)
				if st := a.fwCheck(a.srv, a.peers, a.pol); st.State != "no-jump" {
					t.Errorf("koruma silinince no-jump beklenirdi: %+v", st)
				}
				a.tick()
				if st := a.fwCheck(a.srv, a.peers, a.pol); st.State != "ok" {
					t.Errorf("tur sonrası ok beklenirdi: %+v", st)
				}
				closed("onarılmış")

				// Port değişince koruma yeni porta geçer, eskisi kalmaz; panel başka adresteyse kural yoktur.
				sync(net.JoinHostPort(c.ip, "5001"))
				reach("port değişti", "ext", 5001, false)
				if n := strings.Count(rules(), "kut:skel:in-panel"); n != 1 {
					t.Errorf("tek koruma kuralı olmalı, %d var:\n%s", n, rules())
				}
				sync("127.0.0.1:5000")
				if strings.Contains(rules(), "kut:skel:in-panel") {
					t.Errorf("panel VPN adresinde değilken koruma olmamalı:\n%s", rules())
				}

				// Kancalar ve kaldırma
				hooks := func(ls ...[]string) {
					for _, l := range slices.Concat(ls...) {
						if !strings.Contains(l, "sysctl") {
							sh(t, strings.ReplaceAll(l, "%i", "wg0"))
						}
					}
				}
				clean := func(step string) {
					t.Helper()
					if r := rules(); strings.Contains(r, "kut:") || strings.Contains(r, "KUT-") {
						t.Errorf("%s: Kut kuralı kalmamalı:\n%s", step, r)
					}
				}
				sync(listen)
				hooks(postDown(a.srv, listen), postDown6(a.srv, listen))
				clean("PostDown")
				hooks(postUp(a.srv, listen), postUp6(a.srv, listen))
				reach("yalnız PostUp", "ext", 5000, false)
				reach("yalnız PostUp", "srv", 5000, true)
				removeKutFirewall(ipt)
				removeKutFirewall(ipt6)
				clean("kaldırma")
				sync(listen)
				a.teardown6(a.srv)
				if r := sh(t, "ip6tables -S"); strings.Contains(r, "kut:") {
					t.Errorf("IPv6 kapatılınca kural kalmamalı:\n%s", r)
				}
			})
			if skip != "" {
				t.Skip(skip)
			}
		})
	}
}

// Kuralların hepsi tek netlink isteğiyle yazılır; çok cihazda istek, soketin varsayılan gönderme tamponunu aşar ve
// iptables tamponu SO_SNDBUFFORCE ile büyütür. Bunun için ilk kullanıcı ad alanında CAP_NET_ADMIN gerekir: `unshare -rn`
// altında çekirdek izin vermez ("Message too long"). Yalnızca o durumda atlanır; gerçek root'ta (CI) hata sayılır.
func TestNetnsManyDevices(t *testing.T) {
	var skip string
	inNetns(t, func() {
		a := fwApp(t)
		var peers []Peer
		for i := range 60 {
			peers = append(peers, Peer{ID: fmt.Sprintf("d%d", i), Name: fmt.Sprintf("d%d", i), IP: fmt.Sprintf("10.77.0.%d", i+2),
				PublicKey: fmt.Sprintf("K%d", i), Enabled: true, Internet: true, Policies: []string{"p"}})
		}
		pols := []Policy{{ID: "p", Name: "P", Server: "listed", Rules: []Rule{
			{Target: "server", Proto: "tcp", Ports: "22,80,443"}, {Target: "all", Proto: "any"}}}}
		if err := a.syncFirewall(a.srv, peers, pols); err != nil {
			uid, _ := os.ReadFile("/proc/self/uid_map")
			userns := strings.Join(strings.Fields(string(uid)), " ") != "0 0 4294967295"
			if userns && strings.Contains(err.Error(), "Message too long") {
				skip = "kullanıcı ad alanında SO_SNDBUFFORCE reddedilir, 60 cihazın kuralları tek istekte gönderilemez: " + err.Error()
				return
			}
			t.Errorf("syncFirewall: %v", err)
			return
		}
		if st := a.fwVerify(a.srv, peers, pols); st.State != "ok" {
			t.Errorf("fwVerify: %+v", st)
		}
		if n := strings.Count(sh(t, "iptables -S KUT-IN"), "--dport 443 "); n != 60 {
			t.Errorf("60 cihazın 443 izni çekirdekte olmalı, %d var", n)
		}
	})
	if skip != "" {
		t.Skip(skip)
	}
}
