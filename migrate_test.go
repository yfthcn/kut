package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Şema 2 → 3 geçişi: v0.16'nın yazdığı biçimdeki ham JSON (Peer.policy, Rule.target=device + device, sunucu kipi
// olmayan profil). Fikstür; karşılıklı kural, grup varsayılanı, kullanılmayan profil ve silinmiş cihaza kural taşır.
func schema2Files(t *testing.T) (server, peers, policies []byte) {
	t.Helper()
	spriv, spub, _ := mustKeys(t)
	_, pa, ka := mustKeys(t)
	_, pb, kb := mustKeys(t)
	_, pc, kc := mustKeys(t)
	server = []byte(`{"private_key":"` + spriv + `","public_key":"` + spub + `","endpoint":"203.0.113.10","port":51820,` +
		`"subnet":"10.77.0.0/24","iface":"wg0","conf_path":"/etc/wireguard/wg0.conf","settings":{"dns":"1.1.1.1","mtu":0,"keepalive":25,"block_private":true,"update_check":false},"schema":2}`)
	peers = []byte(`[
  {"id":"a","name":"Ali","public_key":"` + pa + `","psk":"` + ka + `","ip":"10.77.0.2","enabled":true,"internet":true,"policy":"p1","group":"Aile","created":"2026-01-01T00:00:00Z"},
  {"id":"b","name":"Veli","public_key":"` + pb + `","psk":"` + kb + `","ip":"10.77.0.3","enabled":true,"internet":false,"group":"Aile","created":"2026-01-01T00:00:00Z"},
  {"id":"c","name":"Can","public_key":"` + pc + `","psk":"` + kc + `","ip":"10.77.0.4","enabled":false,"internet":false,"policy":"","created":"2026-01-01T00:00:00Z"}
]`)
	policies = []byte(`[
  {"id":"p1","name":"Ev","rules":[
    {"target":"server","proto":"tcp","ports":"22"},
    {"target":"device","device":"b","proto":"tcp","ports":"443","both":true,"note":"web"},
    {"target":"device","device":"gone","proto":"udp","ports":"53","both":true},
    {"target":"device","device":"gone2","proto":"icmp"},
    {"target":"all","proto":"icmp","schedule":{"days":[1,2],"from":"08:00","to":"17:00","scope":"tunnel"}}
  ],"created":"2026-01-01T00:00:00Z"},
  {"id":"p2","name":"Aile","rules":[{"target":"all","proto":"any"}],"groups":["Aile"],"created":"2026-01-01T00:00:00Z"},
  {"id":"p3","name":"Boşta","rules":[],"created":"2026-01-01T00:00:00Z"}
]`)
	return server, peers, policies
}

// wantSchema3: fikstürün beklenen şema-3 karşılığı (elle yazılmış).
func wantSchema3() ([]Peer, []Policy) {
	peers := []Peer{
		{ID: "a", Policies: []string{"p1"}, Group: "Aile"},
		{ID: "b", Policies: []string{"p2"}, Group: "Aile"}, // 0.16: grubun varsayılanı yalnızca profilsiz üyeye; doğrudan atanır
		{ID: "c"},
	}
	pols := []Policy{
		{ID: "p1", Name: "Ev", Server: "listed", Rules: []Rule{
			{Target: "server", Proto: "tcp", Ports: "22"},
			{Target: "select", Devices: []string{"b"}, Proto: "tcp", Ports: "443", Both: true, Note: "web"},
			{Target: "all", Proto: "icmp", Schedule: &Schedule{Days: []int{1, 2}, From: "08:00", To: "17:00", Scope: "tunnel"}},
		}},
		{ID: "p2", Name: "Aile", Server: "listed", Rules: []Rule{{Target: "all", Proto: "any"}}}, // a'nın doğrudan profili var: grup varsayılanlıktan çıkar
		{ID: "p3", Name: "Boşta", Server: "listed", Rules: []Rule{}},
	}
	return peers, pols
}

func checkSchema3(t *testing.T, srvB, peersB, polsB []byte) {
	t.Helper()
	var s Server
	var ps []Peer
	var pl []Policy
	if json.Unmarshal(srvB, &s) != nil || json.Unmarshal(peersB, &ps) != nil || json.Unmarshal(polsB, &pl) != nil {
		t.Fatal("geçiş çıktısı okunamadı")
	}
	if s.Schema != 3 || s.Endpoint != "203.0.113.10" || s.cfg().DNS != "1.1.1.1" {
		t.Errorf("server.json: şema %d, uç nokta %q, dns %q", s.Schema, s.Endpoint, s.cfg().DNS)
	}
	if strings.Contains(string(peersB), `"policy"`) || strings.Contains(string(polsB), `"device"`) {
		t.Errorf("eski alanlar kalmamalı:\n%s\n%s", peersB, polsB)
	}
	wp, wl := wantSchema3()
	if len(ps) != len(wp) {
		t.Fatalf("cihaz sayısı %d, beklenen %d", len(ps), len(wp))
	}
	for i := range wp {
		if ps[i].ID != wp[i].ID || !reflect.DeepEqual(ps[i].Policies, wp[i].Policies) || ps[i].Group != wp[i].Group || ps[i].PublicKey == "" || ps[i].IP == "" {
			t.Errorf("cihaz %d: %+v, beklenen kimlik %q profiller %v grup %q", i, ps[i], wp[i].ID, wp[i].Policies, wp[i].Group)
		}
	}
	for i := range pl {
		pl[i].Created = wl[i].Created // zaman karşılaştırmanın dışında
	}
	if !reflect.DeepEqual(pl, wl) {
		got, _ := json.Marshal(pl)
		want, _ := json.Marshal(wl)
		t.Errorf("profiller\n got %s\nwant %s", got, want)
	}
}

func TestMigrateDataDirSchema2(t *testing.T) {
	dir := initDir(t)
	srvB, peersB, polsB := schema2Files(t)
	for name, b := range map[string][]byte{"server.json": srvB, "peers.json": peersB, "policies.json": polsB} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadApp(dir, true); err != nil {
		t.Fatalf("geçişli açılış: %v", err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	checkSchema3(t, read("server.json"), read("peers.json"), read("policies.json"))
	bk, _ := filepath.Glob(filepath.Join(dir, "backup-schema2-*"))
	if len(bk) != 1 {
		t.Fatalf("tek bir geçiş yedeği beklenir: %v", bk)
	}
	if fi, err := os.Stat(bk[0]); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("yedek dizini 0700 olmalı: %v", fi)
	}
	for name, orig := range map[string][]byte{"server.json": srvB, "peers.json": peersB, "policies.json": polsB} {
		b, err := os.ReadFile(filepath.Join(bk[0], name))
		if err != nil || string(b) != string(orig) {
			t.Errorf("yedekteki %s özgün içerik olmalı: %v", name, err)
		}
	}
	// ikinci açılış: geçiş yok, yeni yedek yok, dosyalar aynı
	before := read("policies.json")
	if _, err := loadApp(dir, true); err != nil {
		t.Fatal(err)
	}
	if bk2, _ := filepath.Glob(filepath.Join(dir, "backup-schema2-*")); len(bk2) != 1 {
		t.Errorf("ikinci açılış yeni yedek almamalı: %v", bk2)
	}
	if string(read("policies.json")) != string(before) {
		t.Error("ikinci açılış dosyayı değiştirmemeli")
	}
}

// Şema 2 yedeği geri yüklenebilir: aynı geçiş bellekte uygulanır (yüklenen dosya zaten yedektir).
func TestMigrateSchema2Backup(t *testing.T) {
	srvB, peersB, polsB := schema2Files(t)
	adm, err := newAdmin("uzun-bir-parola-123")
	if err != nil {
		t.Fatal(err)
	}
	got, notes, err := parseBackup(tarGz(t, []tarEntry{{"server.json", srvB}, {"peers.json", peersB}, {"policies.json", polsB}, {"admin.json", mustJSON(t, adm)}}))
	if err != nil {
		t.Fatalf("şema 2 yedeği kabul edilmeli: %v", err)
	}
	// geri yüklemede de geçiş notları döner (web günlüğe, CLI çıktıya yazar)
	var txt []string
	for _, n := range notes {
		txt = append(txt, n.text("en"))
	}
	if all := strings.Join(txt, "\n"); !strings.Contains(all, "gone") || !strings.Contains(all, "Aile") {
		t.Errorf("geri yükleme geçiş notlarını döndürmeli:\n%s", all)
	}
	checkSchema3(t, got["server.json"], got["peers.json"], got["policies.json"])
	// geri yüklenen veri dizini doğrudan açılır, yeniden geçiş gerekmez
	dir := t.TempDir()
	if err := applyBackupFiles(dir, got); err != nil {
		t.Fatal(err)
	}
	if _, err := loadApp(dir, true); err != nil {
		t.Fatalf("geri yüklenen veri açılmalı: %v", err)
	}
	if bk, _ := filepath.Glob(filepath.Join(dir, "backup-schema2-*")); len(bk) != 0 {
		t.Errorf("geri yüklemede veri dizinine geçiş yedeği yazılmamalı: %v", bk)
	}
}

// Profiller ve cihazlar dosyası olmayan şema-2 kurulumu (hiç cihaz eklenmemiş) da geçer.
func TestMigrateSchema2Minimal(t *testing.T) {
	dir := initDir(t)
	var s Server
	if err := loadJSON(serverPath(dir), &s); err != nil {
		t.Fatal(err)
	}
	s.Schema = 2
	if err := saveJSON(serverPath(dir), s); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(policiesPath(dir))
	if _, err := loadApp(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := loadJSON(serverPath(dir), &s); err != nil || s.Schema != currentSchema {
		t.Fatalf("şema güncellenmeli: %d %v", s.Schema, err)
	}
	if _, err := os.Stat(policiesPath(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("olmayan dosya geçişte oluşturulmamalı: %v", err)
	}
}

// Geçiş erişimi değiştirmez: her cihazın izin kümesi ve sunucu kipi, 0.16 anlamıyla (aşağıda bağımsız olarak yeniden
// yazılmış) hesaplanan şema-2 durumuyla geçiş sonrası şema-3 durumunda aynıdır.
//
// 0.16 anlamı: doğrudan profil (policy) varsa yalnızca o (bulunamıyorsa kuralsız, her şeyi kapatan profil);
// yoksa grubun varsayılan profili (büyük/küçük harf duyarsız); hiçbiri yoksa profilsiz. Profilli cihazın sunucu
// tarafı listeyle sınırlı (listed), profilsizinki açık (""). Silinmiş cihaza giden ya da ondan gelen izin etkisizdir.
type v2Peer struct {
	ID, Policy, Group string
}
type v2Rule struct {
	Target, Device, Proto, Ports string
	Both                         bool
	Schedule                     *Schedule
}
type v2Pol struct {
	ID     string
	Groups []string
	Rules  []v2Rule
}

func schedKey(s *Schedule) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func access16(t *testing.T, peersB, polsB []byte) (grants map[string][]string, mode map[string]string) {
	t.Helper()
	var ps []v2Peer
	var pl []v2Pol
	if err := json.Unmarshal(peersB, &ps); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(polsB, &pl); err != nil {
		t.Fatal(err)
	}
	exists := map[string]bool{}
	for _, p := range ps {
		exists[p.ID] = true
	}
	grants, mode = map[string][]string{}, map[string]string{}
	add := func(src, dst, key string) {
		if exists[src] && (dst == "server" || dst == "all" || exists[dst]) {
			grants[src] = append(grants[src], src+">"+dst+" "+key)
		}
	}
	for _, p := range ps {
		mode[p.ID] = ""
		var pol *v2Pol
		switch {
		case p.Policy != "":
			mode[p.ID] = "listed"
			for i := range pl {
				if pl[i].ID == p.Policy {
					pol = &pl[i]
				}
			}
		case p.Group != "":
			for i := range pl {
				for _, g := range pl[i].Groups {
					if strings.EqualFold(g, p.Group) {
						pol, mode[p.ID] = &pl[i], "listed"
					}
				}
			}
		}
		if pol == nil {
			continue
		}
		for _, r := range pol.Rules {
			key := r.Proto + "/" + r.Ports + " " + schedKey(r.Schedule)
			switch r.Target {
			case "server", "all":
				add(p.ID, r.Target, key)
			case "device":
				add(p.ID, r.Device, key)
				if r.Both {
					add(r.Device, p.ID, key+" rev")
				}
			}
		}
	}
	return grants, mode
}

func access3(peers []Peer, pols []Policy) (grants map[string][]string, mode map[string]string) {
	grants, mode = map[string][]string{}, map[string]string{}
	for _, p := range peers {
		_, _, mode[p.ID] = viewAccess(p, pols)
	}
	for _, g := range grantsAt(peers, pols, time.Now(), true) {
		key := g.Rule.Proto + "/" + g.Rule.Ports + " " + schedKey(g.Rule.Schedule)
		if g.Reverse {
			key += " rev"
		}
		grants[g.Src] = append(grants[g.Src], g.Src+">"+g.Dst+" "+key)
	}
	return grants, mode
}

func sameAccess(t *testing.T, name string, peersB, polsB []byte) (peers []Peer, pols []Policy, notes []migNote) {
	t.Helper()
	srvB, _, _ := schema2Files(t)
	got := map[string][]byte{"server.json": srvB, "peers.json": peersB, "policies.json": polsB}
	notes, err := migrateV2(got)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if json.Unmarshal(got["peers.json"], &peers) != nil || json.Unmarshal(got["policies.json"], &pols) != nil {
		t.Fatalf("%s: geçiş çıktısı okunamadı", name)
	}
	wg, wm := access16(t, peersB, polsB)
	gg, gm := access3(peers, pols)
	norm := func(m map[string][]string) string {
		var out []string
		for k, v := range m {
			v = slices.Clone(v)
			slices.Sort(v)
			out = append(out, k+": "+strings.Join(slices.Compact(v), " | "))
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	if norm(wg) != norm(gg) {
		t.Errorf("%s: izinler değişti\n 0.16:\n%s\n geçiş sonrası:\n%s", name, norm(wg), norm(gg))
	}
	if fmt.Sprint(wm) != fmt.Sprint(gm) {
		t.Errorf("%s: sunucu kipi değişti: 0.16 %v, geçiş sonrası %v", name, wm, gm)
	}
	return peers, pols, notes
}

func TestMigrateKeepsAccess(t *testing.T) {
	_, peersB, polsB := schema2Files(t)
	peers, _, _ := sameAccess(t, "fikstür", peersB, polsB)
	// elle: a (doğrudan "Ev", Aile grubunda) Aile'nin "her şey" kuralını almamalı
	for _, g := range grantsAt(peers, mustPols(t, peersB, polsB), time.Now(), true) {
		if g.Src == "a" && g.Rule.Proto == "any" {
			t.Errorf("a'ya grup varsayılanının kuralı geçmemeli: %+v", g)
		}
	}

	// Hiçbir üyesinin doğrudan profili olmayan grup: varsayılan aynen kalır, kimseye doğrudan atanmaz.
	_, pols, _ := sameAccess(t, "temiz grup",
		[]byte(`[{"id":"x","name":"x","ip":"10.77.0.2","group":"Çocuk"},{"id":"y","name":"y","ip":"10.77.0.3","group":"çocuk"},{"id":"z","name":"z","ip":"10.77.0.4"}]`),
		[]byte(`[{"id":"k","name":"K","groups":["Çocuk"],"rules":[{"target":"server","proto":"tcp","ports":"25565"}]}]`))
	if !slices.Equal(pols[0].Groups, []string{"Çocuk"}) {
		t.Errorf("temiz grupta varsayılan kalmalı: %v", pols[0].Groups)
	}

	// Doğrudan profili bulunamayan üye (0.16: her şeyi kapatır), harf farkı, iki gruplu profil (yalnızca karışık
	// grup çıkar), profilsiz ve grupsuz cihaz.
	peers, pols, notes := sameAccess(t, "karışık",
		[]byte(`[
  {"id":"m1","name":"m1","ip":"10.77.0.2","group":"AILE","policy":"yok"},
  {"id":"m2","name":"m2","ip":"10.77.0.3","group":"aile"},
  {"id":"m3","name":"m3","ip":"10.77.0.4","group":"Misafir"},
  {"id":"m4","name":"m4","ip":"10.77.0.5","policy":"q"},
  {"id":"m5","name":"m5","ip":"10.77.0.6"}
]`),
		[]byte(`[
  {"id":"g","name":"G","groups":["Aile","Misafir"],"rules":[{"target":"device","device":"m4","proto":"tcp","ports":"80","both":true}]},
  {"id":"q","name":"Q","rules":[{"target":"all","proto":"icmp"}]}
]`))
	if !slices.Equal(pols[0].Groups, []string{"Misafir"}) {
		t.Errorf("yalnızca doğrudan profilli üyesi olan grup çıkmalı: %v", pols[0].Groups)
	}
	want := map[string][]string{"m1": {"yok"}, "m2": {"g"}, "m3": nil, "m4": {"q"}, "m5": nil}
	for _, p := range peers {
		if !slices.Equal(p.Policies, want[p.ID]) {
			t.Errorf("%s: profiller %v, beklenen %v", p.ID, p.Policies, want[p.ID])
		}
	}
	if !slices.ContainsFunc(notes, func(n migNote) bool {
		return n.Key == "migrate.group_default" && n.Params["group"] == "Aile" && n.Params["devices"] == "m2"
	}) {
		t.Errorf("grup değişikliği notta yazılmalı: %v", notes)
	}
}

func mustPols(t *testing.T, peersB, polsB []byte) []Policy {
	t.Helper()
	srvB, _, _ := schema2Files(t)
	got := map[string][]byte{"server.json": srvB, "peers.json": peersB, "policies.json": polsB}
	if _, err := migrateV2(got); err != nil {
		t.Fatal(err)
	}
	var pols []Policy
	if err := json.Unmarshal(got["policies.json"], &pols); err != nil {
		t.Fatal(err)
	}
	return pols
}

// kut restore şema-2 yedeğini çevirince bunu ve her değişikliği komut çıktısında, seçilen dilde yazar.
func TestCLIRestoreSchema2PrintsNotes(t *testing.T) {
	srvB, peersB, polsB := schema2Files(t)
	adm, err := newAdmin("uzun-bir-parola-123")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "b.tar.gz")
	if err := os.WriteFile(file, tarGz(t, []tarEntry{{"server.json", srvB}, {"peers.json", peersB}, {"policies.json", polsB}, {"admin.json", mustJSON(t, adm)}}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"en", "tr"} {
		t.Setenv("KUT_LANG", l)
		var err error
		out := captureOut(t, &os.Stdout, func() { err = cmdRestore([]string{"-data", t.TempDir(), "-f", file}) })
		if err != nil {
			t.Fatal(err)
		}
		head := T(l, "cli.restore.migrated", nil)
		group := T(l, "migrate.group_default", map[string]any{"group": "Aile", "policy": "Aile", "devices": "Veli"})
		dropped := T(l, "migrate.rule_dropped", map[string]any{"policy": "Ev", "n": 3, "device": "gone"})
		unprofiled := T(l, "migrate.unprofiled", map[string]any{"devices": "Can"})
		for _, want := range []string{head, group, dropped, unprofiled} {
			if strings.HasPrefix(want, "cli.") || strings.HasPrefix(want, "migrate.") || !strings.Contains(out, want) {
				t.Errorf("%s: çıktıda %q yok:\n%s", l, want, out)
			}
		}
	}
}

// Panelden geri yükleme (openBackup) geçişi ve notlarını servis günlüğüne yazar.
func TestWebRestoreSchema2LogsNotes(t *testing.T) {
	a := testApp(t)
	srvB, peersB, polsB := schema2Files(t)
	adm, err := newAdmin("uzun-bir-parola-123")
	if err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if _, err := a.openBackup(tarGz(t, []tarEntry{{"server.json", srvB}, {"peers.json", peersB}, {"policies.json", polsB}, {"admin.json", mustJSON(t, adm)}}), ""); err != nil {
		t.Fatal(err)
	}
	lang := a.srvLang()
	for _, want := range []string{T(lang, "cli.restore.migrated", nil), "gone", "Aile"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("günlükte %q yok:\n%s", want, logs.String())
		}
	}
}

// Geçiş yarıda kesilirse (her yazmadan sonra) yeniden çalıştırma kesintisiz geçişle aynı dosyaları verir: grup
// varsayılanı, kendi profili olan üye, silinmiş cihaza kural ve seçili hedefler dahil.
func TestMigrateResumesAfterCrash(t *testing.T) {
	srvB, peersB, polsB := schema2Files(t)
	setup := func() string {
		dir := t.TempDir()
		for name, b := range map[string][]byte{"server.json": srvB, "peers.json": peersB, "policies.json": polsB} {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	read := func(dir string) (out [3]string) {
		for i, name := range []string{"server.json", "peers.json", "policies.json"} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			out[i] = string(b)
		}
		return out
	}
	old := migrateWrite
	t.Cleanup(func() { migrateWrite = old })
	whole := setup()
	if err := migrateDir(whole); err != nil {
		t.Fatal(err)
	}
	want := read(whole)
	checkSchema3(t, []byte(want[0]), []byte(want[1]), []byte(want[2]))
	for stop := range 3 {
		dir := setup()
		n := 0
		migrateWrite = func(path string, b []byte) error {
			if n == stop {
				return errors.New("kesildi")
			}
			n++
			return old(path, b)
		}
		if err := migrateDir(dir); err == nil {
			t.Fatalf("%d. yazmadan sonra kesinti bekleniyordu", stop)
		}
		migrateWrite = old
		bk, _ := filepath.Glob(filepath.Join(dir, "backup-schema2-*"))
		if len(bk) != 1 {
			t.Fatalf("yedek: %v", bk)
		}
		if err := os.Rename(bk[0], filepath.Join(dir, "ilk-yedek")); err != nil { // aynı saniyede ikinci yedek adı çakışmasın
			t.Fatal(err)
		}
		if err := migrateDir(dir); err != nil {
			t.Fatalf("%d yazmadan sonra yeniden geçiş: %v", stop, err)
		}
		if got := read(dir); got != want {
			t.Errorf("%d yazmadan sonra kesilen geçiş farklı sonuç verdi\n got %s\nwant %s", stop, got, want)
		}
	}
}

// Çevrilmiş dosyalar geçişten bir daha geçerse değişmez: host kipi, seçili hedefler ve profil listeleri korunur.
func TestMigrateKeepsConverted(t *testing.T) {
	srvB, _, _ := schema2Files(t)
	peers := []Peer{{ID: "a", Name: "a", IP: "10.77.0.2", Policies: []string{"p", "q"}, Group: "G"}, {ID: "b", Name: "b", IP: "10.77.0.3"}}
	pols := []Policy{
		{ID: "p", Name: "P", Server: "host", Rules: []Rule{{Target: "select", Devices: []string{"b"}, Groups: []string{"G"}, Proto: "tcp", Ports: "80", Both: true}}},
		{ID: "q", Name: "Q", Server: "listed", Rules: []Rule{}},
	}
	got := map[string][]byte{"server.json": srvB, "peers.json": mustJSON(t, peers), "policies.json": mustJSON(t, pols)}
	if _, err := migrateV2(got); err != nil {
		t.Fatal(err)
	}
	var gp []Peer
	var gl []Policy
	if json.Unmarshal(got["peers.json"], &gp) != nil || json.Unmarshal(got["policies.json"], &gl) != nil {
		t.Fatal("çıktı okunamadı")
	}
	if !reflect.DeepEqual(gp, peers) || !reflect.DeepEqual(gl, pols) {
		t.Errorf("çevrilmiş veri değişti:\n%+v\n%+v", gp, gl)
	}
}

// Profilsiz cihazlar 0.17'den beri sunucuda yayınlanan servislere ulaşır: geçiş bunu tek notta, adlarıyla söyler.
func TestMigrateNotesUnprofiled(t *testing.T) {
	srvB, peersB, polsB := schema2Files(t)
	run := func(peersB []byte) []migNote {
		notes, err := migrateV2(map[string][]byte{"server.json": srvB, "peers.json": peersB, "policies.json": slices.Clone(polsB)})
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(notes, func(n migNote) bool { return n.Key != "migrate.unprofiled" })
	}
	n := run(slices.Clone(peersB))
	if len(n) != 1 || n[0].Params["devices"] != "Can" { // Ali ve Veli profilli
		t.Fatalf("not: %+v", n)
	}
	for l, w := range map[string]string{"en": "Docker", "tr": "Docker"} {
		if txt := n[0].text(l); !strings.Contains(txt, w) || !strings.Contains(txt, "Can") {
			t.Errorf("%s: %q", l, txt)
		}
	}
	if n := run([]byte(strings.ReplaceAll(string(peersB), `"policy":""`, `"policy":"p3"`))); len(n) != 0 {
		t.Errorf("profilsiz cihaz yokken not olmamalı: %+v", n)
	}
}
