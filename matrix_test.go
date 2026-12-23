package main

import (
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"testing"
	"time"
)

// matrixFixture: n cihazlı karışık veri: host, listed, çok profilli, profilsiz, grup varsayılanlı ve bulunamayan
// profilli cihazlar; karşılıklı, zamanlı ve grup hedefli kurallar; kapalı ve dondurulmuş cihazlar. Adlar sıralıdır:
// raporun matrisi cihaz sırasıyla aynı sıradadır.
func matrixFixture(n int) ([]Peer, []Policy) {
	future := time.Now().Add(time.Hour)
	never := &Schedule{Days: []int{(int(time.Now().Weekday()) + 3) % 7}, From: "10:00", To: "11:00", Scope: "tunnel"}
	peers := make([]Peer, n)
	id := func(i int) string { return fmt.Sprintf("d%03d", i%n) }
	for i := range peers {
		p := Peer{ID: id(i), Name: "n" + id(i), IP: fmt.Sprintf("10.77.0.%d", i+2), Enabled: true, Group: []string{"", "Ev", "ev", "İş"}[i%4]}
		switch i % 6 {
		case 0:
			p.Policies = []string{"host"}
		case 1:
			p.Policies = []string{"listed", "mix"}
		case 2:
			p.Policies = []string{"mix"}
		case 3:
			p.Policies = []string{"gone"}
		case 5:
			p.Policies = []string{"host", "listed"}
		}
		switch i % 11 {
		case 7:
			p.Enabled = false
		case 9:
			p.FrozenUntil = &future
		}
		peers[i] = p
	}
	pols := []Policy{
		{ID: "host", Name: "Host", Server: "host", Rules: []Rule{
			{Target: "server", Proto: "tcp", Ports: "22"},
			{Target: "select", Groups: []string{"EV"}, Proto: "tcp", Ports: "8096", Both: true},
		}},
		{ID: "listed", Name: "Listed", Server: "listed", Rules: []Rule{
			{Target: "server", Proto: "tcp", Ports: "80,443"},
			{Target: "all", Proto: "icmp"},
			{Target: "all", Proto: "any", Schedule: never},
		}},
		{ID: "mix", Name: "Mix", Server: "listed", Rules: []Rule{
			{Target: "select", Devices: []string{id(0), id(4), id(7)}, Proto: "udp", Ports: "53", Note: "dns", Both: true},
			{Target: "select", Devices: []string{id(4)}, Groups: []string{"İş"}, Proto: "tcp", Ports: "445"},
			{Target: "select", Devices: []string{id(3)}, Proto: "tcp", Ports: "1", Both: true, Schedule: never},
		}},
		{ID: "grp", Name: "Grup", Server: "listed", Groups: []string{"İş"}, Rules: []Rule{{Target: "server", Proto: "udp"}}},
	}
	return peers, pols
}

// refCell: matris hücresinin bağımsız hesabı (0.17.0'daki hâli: izin listesi her hücrede baştan üretilir).
func refCell(peers []Peer, pols []Policy, src Peer, dst string, panelPort int, free bool, now time.Time) (result, text string) {
	ea := effectiveAccess(src, pols)
	if dst == "server" && ea.Host {
		return "host", T("en", "access.matrix_host_mode", map[string]any{"port": panelPort})
	}
	if !ea.Has {
		if dst == "server" {
			return "host", T("en", "access.matrix_host", map[string]any{"port": panelPort})
		}
		if free {
			return "allow", T("en", "access.matrix_free", nil)
		}
	}
	var parts []string
	for _, g := range grants(peers, pols, now) {
		if g.Src == src.ID && g.hits(dst) && !slices.Contains(parts, g.Rule.textIn("en")) {
			parts = append(parts, g.Rule.textIn("en"))
		}
	}
	if len(parts) == 0 {
		return "deny", ""
	}
	return "allow", strings.Join(parts, "; ")
}

// Raporun erişim matrisi, her hücresi ayrı hesaplanan başvuruyla birebir aynıdır.
func TestReportMatrixMatchesReference(t *testing.T) {
	for _, n := range []int{6, 25, 40} {
		for _, free := range []bool{false, true} {
			a := testApp(t)
			a.peers, a.pol = matrixFixture(n)
			c := a.srv.cfg()
			c.PeerFree = free
			a.srv.Settings = &c
			now := time.Now()
			m := a.buildReport("en").Matrix
			if len(m) != n {
				t.Fatalf("%d satır, beklenen %d", len(m), n)
			}
			seen := map[string]int{}
			for i, src := range a.peers {
				if len(m[i]) != n+1 {
					t.Fatalf("satır %d: %d hücre", i, len(m[i]))
				}
				for j := range n + 1 {
					want := matrixCell{}
					switch {
					case i == j:
						want.Result = "self"
					case !src.active(now) || j < n && !a.peers[j].active(now):
						want = matrixCell{"deny", "device is off or frozen"}
					case j < n:
						want.Result, want.Text = refCell(a.peers, a.pol, src, a.peers[j].ID, a.panelPort(), free, now)
					default:
						want.Result, want.Text = refCell(a.peers, a.pol, src, "server", a.panelPort(), free, now)
					}
					seen[want.Result]++
					if m[i][j] != want {
						t.Errorf("n=%d free=%v %s→%d: %+v, beklenen %+v", n, free, src.ID, j, m[i][j], want)
					}
				}
			}
			for _, r := range []string{"allow", "deny", "host", "self"} {
				if seen[r] == 0 {
					t.Errorf("n=%d: fikstür %q sonucunu hiç üretmiyor", n, r)
				}
			}
		}
	}
}

func BenchmarkBuildReport(b *testing.B) {
	log.SetOutput(io.Discard)
	for _, n := range []int{50, 100} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			a := &App{dataDir: b.TempDir(), dry: true, srv: Server{Endpoint: "203.0.113.10", Port: 51820, Subnet: "10.77.0.0/24", Iface: "wg0"}}
			a.peers, a.pol = matrixFixture(n)
			for b.Loop() {
				a.buildReport("en")
			}
		})
	}
}
