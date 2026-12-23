package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Erişim açıklayıcısı ve matris: etkin profiller, sunucu kipi, seçili hedef, yayınlanan servisler.
func reach3Fixture() ([]Peer, []Policy) {
	peers := []Peer{
		{ID: "h", Name: "Host", IP: "10.77.0.2", Enabled: true, Policies: []string{"ph"}},
		{ID: "l", Name: "Listed", IP: "10.77.0.3", Enabled: true, Policies: []string{"pl", "pe"}},
		{ID: "k", Name: "Kid", IP: "10.77.0.4", Enabled: true, Group: "Aile"},
		{ID: "u", Name: "Bare", IP: "10.77.0.5", Enabled: true},
	}
	pols := []Policy{
		{ID: "ph", Name: "Ev", Server: "host", Rules: []Rule{{Target: "select", Groups: []string{"aile"}, Proto: "tcp", Ports: "8096", Both: true}}},
		{ID: "pl", Name: "Sınırlı", Server: "listed", Rules: []Rule{{Target: "server", Proto: "tcp", Ports: "8080"}}},
		{ID: "pe", Name: "Boş", Server: "listed"},
	}
	return peers, pols
}

func TestEvalReachServerModes(t *testing.T) {
	now := time.Now()
	peers, pols := reach3Fixture()
	h, l, k, u := peers[0], peers[1], peers[2], peers[3]
	chk := func(src Peer, dst, proto string, port int, want, reasonHas string) {
		t.Helper()
		v := evalReach("en", peers, pols, src, dst, proto, port, 5000, false, now)
		if v.Result != want || !strings.Contains(v.Reason, reasonHas) {
			t.Errorf("%s→%s %s/%d: %s (%s), beklenen %s ve %q", src.Name, dst, proto, port, v.Result, v.Reason, want, reasonHas)
		}
	}
	chk(h, "server", "tcp", 22, "host", "Host mode") // host kipi: ufw karar verir
	chk(h, "server", "tcp", 22, "host", "Ev")        // gerekçe profili anar
	chk(h, "server", "tcp", 22, "host", "published") // yayınlanan servisler açık
	chk(h, "server", "tcp", 5000, "allow", "panel")  // panel açık
	chk(u, "server", "tcp", 22, "host", "No access profile")
	chk(u, "server", "tcp", 22, "host", "published")
	chk(l, "server", "tcp", 8080, "allow", "published")   // listed izni yayınlanan servisi de kapsar
	chk(l, "server", "tcp", 5000, "deny", "Sınırlı, Boş") // listed: panel açıkça verilmedikçe kapalı; iki profil de anılır
	chk(h, "k", "tcp", 8096, "allow", "Ev")               // grup üyesine seçili hedef
	chk(k, "h", "tcp", 8096, "allow", "mutual")           // profilsiz grup üyesine karşılıklı kuralın ters yönü
	chk(h, "u", "tcp", 8096, "deny", "")                  // grup dışında
	chk(l, "k", "tcp", 8096, "deny", "Sınırlı, Boş")
}

func TestReachSummaryServerModes(t *testing.T) {
	peers, pols := reach3Fixture()
	cell := func(src Peer, dst string) (string, string) {
		gs := slices.DeleteFunc(grants(peers, pols, time.Now()), func(g grant) bool { return g.Src != src.ID })
		return reachSummaryIn("en", gs, effectiveAccess(src, pols), dst, 5000, false)
	}
	if res, txt := cell(peers[0], "server"); res != "host" || !strings.Contains(txt, "host mode") || !strings.Contains(txt, "5000") {
		t.Errorf("host kipi matris hücresi: %s %q", res, txt)
	}
	if res, txt := cell(peers[1], "server"); res != "allow" || !strings.Contains(txt, "8080") {
		t.Errorf("listed matris hücresi: %s %q", res, txt)
	}
	if res, txt := cell(peers[0], "k"); res != "allow" || !strings.Contains(txt, "8096") {
		t.Errorf("seçili hedef matris hücresi: %s %q", res, txt)
	}
}

func TestReportProfileChecks(t *testing.T) {
	a, _ := v5App(t)
	a.peers = []Peer{
		{ID: "1", Name: "yalnız-boş", IP: "10.77.0.2", Enabled: true, Policies: []string{"empty"}},
		{ID: "2", Name: "host-boş", IP: "10.77.0.3", Enabled: true, Policies: []string{"hostempty"}},
		{ID: "3", Name: "yarım", IP: "10.77.0.4", Enabled: true, Policies: []string{"gone", "hostempty"}},
		{ID: "4", Name: "kayıp", IP: "10.77.0.5", Enabled: true, Policies: []string{"gone"}},
	}
	a.pol = []Policy{
		{ID: "empty", Name: "Boş", Server: "listed"},
		{ID: "hostempty", Name: "HostBoş", Server: "host"},
		{ID: "unused", Name: "Kimse", Server: "listed", Rules: []Rule{{Target: "all", Proto: "any"}}},
	}
	got := map[string]string{}
	for _, c := range a.buildReport("en").Checks {
		got[c.ID] = c.Level
	}
	want := map[string]string{"emptypol-empty": "warn", "unusedpol-unused": "info", "missingpol-3": "warn", "missingpol-4": "fail"}
	for id, lv := range want {
		if got[id] != lv {
			t.Errorf("%s: %q, beklenen %q", id, got[id], lv)
		}
	}
	for _, id := range []string{"emptypol-hostempty", "unusedpol-empty", "missingpol-1"} {
		if _, ok := got[id]; ok {
			t.Errorf("%s olmamalı", id)
		}
	}
}

// Cihazın etkin erişimi: giden (sunucu kipiyle, cihazlara kurallarla) ve gelen (karşılıklı kuralın ters yönü dahil).
func TestEffectiveAccessAPI(t *testing.T) {
	a, h := v5App(t)
	c := login(h, "", "correct-horse-battery")
	a.peers, a.pol = reach3Fixture()
	get := func(id string) effAccess {
		t.Helper()
		rec := rqH(h, "GET", "/api/peers/"+id+"/access", nil, c, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", id, rec.Code, rec.Body)
		}
		var v effAccess
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	hv := get("h")
	if hv.ServerMode != "host" || len(hv.Profiles) != 1 || hv.Profiles[0].Name != "Ev" {
		t.Errorf("host cihaz: %+v", hv)
	}
	if len(hv.Out) != 1 || hv.Out[0].ID != "k" || len(hv.Out[0].Rules) != 1 || !strings.Contains(hv.Out[0].Rules[0].Text, "8096") {
		t.Errorf("giden: %+v", hv.Out)
	}
	if len(hv.In) != 1 || hv.In[0].ID != "k" || !hv.In[0].Rules[0].Reverse {
		t.Errorf("gelen (ters yön): %+v", hv.In)
	}
	lv := get("l")
	if lv.ServerMode != "listed" || len(lv.Server) != 1 || !strings.Contains(lv.Server[0].Text, "8080") || lv.Server[0].Policy != "Sınırlı" {
		t.Errorf("listed sunucu izinleri: %+v", lv)
	}
	kv := get("k")
	if kv.ServerMode != "" || len(kv.Out) != 1 || kv.Out[0].ID != "h" || len(kv.In) != 1 || kv.In[0].ID != "h" {
		t.Errorf("profilsiz grup üyesi: %+v", kv)
	}
	if rec := rqH(h, "GET", "/api/peers/yok/access", nil, c, nil); rec.Code != 404 {
		t.Errorf("olmayan cihaz: %d", rec.Code)
	}
}

// Etkin erişim güvenlik duvarıyla aynı etkinlik ölçütünü kullanır: kapalı, dondurulmuş, süresi dolmuş ya da saat
// penceresi dışındaki cihaz ne ulaşan ne ulaşılan olarak listelenir; cihazın kendisi öyleyse listeler boş, işaret açık.
func TestEffectiveAccessInactive(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local) // çarşamba öğlen
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	off := map[string]func(*Peer){
		"kapalı":        func(p *Peer) { p.Enabled = false },
		"dondurulmuş":   func(p *Peer) { p.FrozenUntil = &future },
		"süresi dolmuş": func(p *Peer) { p.ExpiresAt = &past },
		"saat dışı": func(p *Peer) {
			p.Schedule = &Schedule{Days: []int{3}, From: "20:00", To: "21:00", Scope: "tunnel"}
		},
	}
	for name, set := range off {
		for _, free := range []bool{false, true} {
			peers, pols := reach3Fixture()
			set(&peers[2]) // k: h'nin seçili hedefi (karşılıklı), PeerFree'de profilsiz
			for _, p := range peers {
				v := buildAccess("en", peers, pols, p, free, 5000, now)
				if p.ID == "k" {
					if !v.Inactive || v.Free || len(v.Out)+len(v.In)+len(v.Server) != 0 {
						t.Errorf("%s free=%v: etkin olmayan cihaz: %+v", name, free, v)
					}
					continue
				}
				if v.Inactive {
					t.Errorf("%s: %s etkin", name, p.ID)
				}
				for _, l := range append(v.Out, v.In...) {
					if l.ID == "k" {
						t.Errorf("%s free=%v: %s listesinde etkin olmayan k var", name, free, p.ID)
					}
				}
			}
		}
	}
	// kendi listed sunucu izinleri de gösterilmez
	peers, pols := reach3Fixture()
	peers[1].Enabled = false
	if v := buildAccess("en", peers, pols, peers[1], false, 5000, now); !v.Inactive || len(v.Server) != 0 {
		t.Errorf("kapalı listed cihaz: %+v", v)
	}
}

// ufw yoksa ya da kapalıysa rapor uyarır: panel adresine yerel ağdan ulaşılabilir.
func TestReportUfwLevels(t *testing.T) {
	a, _ := v5App(t)
	a.dry = false
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	level := func() string {
		for _, c := range a.buildReport("en").Checks {
			if c.ID == "ufw" {
				return c.Level
			}
		}
		return "yok"
	}
	if l := level(); l != "warn" {
		t.Errorf("ufw kurulu değil: %q, warn beklenir", l)
	}
	for out, want := range map[string]string{
		"Status: inactive":                   "warn",
		"Status: active\n51820/udp ALLOW IN": "ok",
		"Status: active":                     "warn",
	} {
		if err := os.WriteFile(filepath.Join(bin, "ufw"), []byte("#!/bin/sh\nprintf '"+out+"\\n'\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if l := level(); l != want {
			t.Errorf("%q: %q, beklenen %q", out, l, want)
		}
	}
}

// Cihaz adı yeni kayıtta ve yeniden adlandırmada en çok 24 karakter; eskiden kalan 25-32 karakterlik ad yüklenir ve
// ad değişmeden cihaz düzenlenebilir.
func TestDeviceNameLimit(t *testing.T) {
	a, h := v5App(t)
	c := login(h, "", "correct-horse-battery")
	name := func(n int) string { return strings.Repeat("ş", n) } // karakter sayılır, bayt değil
	if r := post(h, "/api/peers", `{"name":"`+name(24)+`"}`, c); r.Code != 200 {
		t.Errorf("24 karakter: %d %s", r.Code, r.Body)
	}
	r := post(h, "/api/peers", `{"name":"`+name(25)+`"}`, c)
	if r.Code != 400 || !strings.Contains(r.Body.String(), `"peer.bad_name"`) || !strings.Contains(r.Body.String(), "24") {
		t.Errorf("25 karakter: %d %s", r.Code, r.Body)
	}
	a.peers[0].Name = name(32)
	path := "/api/peers/" + a.peers[0].ID
	edit := func(n int) int {
		return rqH(h, "PATCH", path, []byte(`{"name":"`+name(n)+`","note":"yeni"}`), c, nil).Code
	}
	if code := edit(32); code != 200 || a.peers[0].Note != "yeni" {
		t.Errorf("adı değişmeyen eski cihaz düzenlenmeli: %d", code)
	}
	if code := edit(30); code != 400 || a.peers[0].Name != name(32) {
		t.Errorf("30 karaktere yeniden adlandırma: %d", code)
	}
	if code := edit(24); code != 200 {
		t.Errorf("24 karaktere yeniden adlandırma: %d", code)
	}
	if !nameRe.MatchString(name(32)) { // validateState (yükleme, geri yükleme) ve profil adları
		t.Error("32 karakterlik kayıtlı ad geçerli kalmalı")
	}
}
