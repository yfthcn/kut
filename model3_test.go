package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Şema 3 erişim modeli: seçili hedef (cihazlar + gruplar), cihaz başına birden çok profil, grup varsayılanlarının
// birleşimi ve sunucu kipi.

func ruleCode(t *testing.T, r Rule, peers []Peer) string {
	t.Helper()
	_, err := normalizeRule(r, peers, 1)
	var ce *codedErr
	if !errors.As(err, &ce) {
		return ""
	}
	return ce.Code
}

func TestNormalizeRuleSelect(t *testing.T) {
	peers := []Peer{{ID: "a", Name: "a"}, {ID: "b", Name: "b"}}
	cases := []struct {
		r    Rule
		want string
	}{
		{Rule{Target: "select", Proto: "tcp"}, "rule.select_empty"},
		{Rule{Target: "select", Devices: []string{"yok"}, Proto: "tcp"}, "rule.device_missing"},
		{Rule{Target: "select", Groups: []string{"a\nb"}, Proto: "tcp"}, "rule.bad_group"},
		{Rule{Target: "server", Devices: []string{"a"}, Proto: "tcp"}, "rule.select_only"},
		{Rule{Target: "all", Groups: []string{"Aile"}, Proto: "tcp"}, "rule.select_only"},
		{Rule{Target: "server", Proto: "tcp", Both: true}, "rule.both_select"},
		{Rule{Target: "all", Proto: "tcp", Both: true}, "rule.both_select"},
		{Rule{Target: "device", Proto: "tcp"}, "rule.bad_target"},
		{Rule{Target: "select", Devices: []string{"a"}, Proto: "tcp", Both: true}, ""},
		{Rule{Target: "select", Groups: []string{"Aile"}, Proto: "any"}, ""},
	}
	for _, c := range cases {
		if got := ruleCode(t, c.r, peers); got != c.want {
			t.Errorf("%+v: kod %q, beklenen %q", c.r, got, c.want)
		}
	}
	got, err := normalizeRule(Rule{Target: " Select ", Devices: []string{"b", "a", "b"}, Groups: []string{" Aile ", "aile", "İş"}, Proto: "tcp"}, peers, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Devices, []string{"b", "a"}) || !slices.Equal(got.Groups, []string{"Aile", "İş"}) || got.Target != "select" {
		t.Errorf("tekilleştirme/kırpma: %+v", got)
	}
}

func TestNormalizePolicyServerMode(t *testing.T) {
	for _, m := range []string{"host", "listed"} {
		if p, err := normalizePolicy(Policy{Name: "x", Server: m}, nil); err != nil || p.Server != m {
			t.Errorf("%q geçerli olmalı: %v", m, err)
		}
	}
	for _, m := range []string{"", "open", "HOST2"} {
		_, err := normalizePolicy(Policy{Name: "x", Server: m}, nil)
		var ce *codedErr
		if !errors.As(err, &ce) || ce.Code != "policy.bad_server" {
			t.Errorf("%q reddedilmeli: %v", m, err)
		}
	}
	if p, err := normalizePolicy(Policy{Name: "x", Server: " Listed "}, nil); err != nil || p.Server != "listed" {
		t.Errorf("küçük harfe ve kırpmaya çevrilmeli: %+v %v", p, err)
	}
}

func TestEffectiveAccessUnion(t *testing.T) {
	pols := []Policy{
		{ID: "g1", Name: "G1", Server: "listed", Groups: []string{"Çocuklar"}},
		{ID: "g2", Name: "G2", Server: "host", Groups: []string{"çocuklar"}},
		{ID: "own", Name: "Özel", Server: "listed"},
	}
	ids := func(ea access) []string {
		var o []string
		for _, p := range ea.Pols {
			o = append(o, p.ID)
		}
		return o
	}
	// doğrudan + iki grup varsayılanı: saf birleşim, doğrudan atanan önce
	ea := effectiveAccess(Peer{Group: "ÇOCUKLAR", Policies: []string{"own"}}, pols)
	if !ea.Has || !slices.Equal(ids(ea), []string{"own", "g1", "g2"}) || !ea.Host {
		t.Errorf("birleşim: %+v", ea)
	}
	// host profil listede önce gelse de kip host kalır (sıra önemsiz)
	if ea := effectiveAccess(Peer{Policies: []string{"g2", "own"}}, pols); !ea.Host {
		t.Errorf("host kipi sıradan bağımsız olmalı: %+v", ea)
	}
	// yalnızca listed profiller: listed kip
	if ea := effectiveAccess(Peer{Policies: []string{"own", "g1", "own"}}, pols); ea.Host || !slices.Equal(ids(ea), []string{"own", "g1"}) {
		t.Errorf("listed kip ve tekilleştirme: %+v", ea)
	}
	// profil yok
	if ea := effectiveAccess(Peer{Group: "Başka"}, pols); ea.Has || len(ea.Pols) != 0 {
		t.Errorf("profilsiz cihaz: %+v", ea)
	}
	// atanan profillerin hepsi kayıp: profilli sayılır, kuralsız ve listed (fail-closed)
	if ea := effectiveAccess(Peer{Policies: []string{"yok1", "yok2"}}, pols); !ea.Has || ea.Host || len(ea.Pols) != 0 || !slices.Equal(ea.Missing, []string{"yok1", "yok2"}) {
		t.Errorf("kayıp profil: %+v", ea)
	}
	// kayıp + grup varsayılanı: kayıp yok sayılır, grup profili geçerli
	if ea := effectiveAccess(Peer{Group: "Çocuklar", Policies: []string{"yok"}}, pols); !slices.Equal(ids(ea), []string{"g1", "g2"}) || !slices.Equal(ea.Missing, []string{"yok"}) {
		t.Errorf("kayıp + grup: %+v", ea)
	}
}

func TestGrantsSelectExpansion(t *testing.T) {
	now := time.Now()
	peers := []Peer{
		{ID: "src", Name: "src", IP: "10.77.0.2", Enabled: true, Policies: []string{"p"}, Group: "Aile"},
		{ID: "a", Name: "a", IP: "10.77.0.3", Enabled: true, Group: "aile"},
		{ID: "b", Name: "b", IP: "10.77.0.4", Enabled: true},
		{ID: "c", Name: "c", IP: "10.77.0.5", Enabled: true, Group: "İş"},
	}
	pols := []Policy{{ID: "p", Name: "P", Server: "listed", Rules: []Rule{
		// a hem cihaz hem grup üyesi olarak seçili; src kendi grubunda ama kendisine izin üretilmez
		{Target: "select", Devices: []string{"a", "b"}, Groups: []string{"Aile"}, Proto: "tcp", Ports: "443", Both: true},
	}}}
	var fwd, rev []string
	for _, g := range grants(peers, pols, now) {
		if g.Reverse {
			if g.Dst != "src" {
				t.Errorf("ters yön profil sahibine dönmeli: %+v", g)
			}
			rev = append(rev, g.Src)
			continue
		}
		if g.Src != "src" {
			t.Errorf("beklenmeyen kaynak: %+v", g)
		}
		fwd = append(fwd, g.Dst)
	}
	if !slices.Equal(fwd, []string{"a", "b"}) || !slices.Equal(rev, []string{"a", "b"}) {
		t.Errorf("genişletme: ileri %v, ters %v", fwd, rev)
	}
	// iki profil aynı cihaza: birleşim (her profil kendi kuralını üretir)
	peers[0].Policies = []string{"p", "q"}
	pols = append(pols, Policy{ID: "q", Name: "Q", Server: "listed", Rules: []Rule{{Target: "server", Proto: "tcp", Ports: "22"}}})
	n := 0
	for _, g := range grants(peers, pols, now) {
		if g.Dst == "server" && g.PolID == "q" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("ikinci profilin kuralı gelmeli: %d", n)
	}
}

// API: cihaza birden çok profil, toplu ekle/çıkar/belirle, aynı grubu iki profil varsayılan yapabilir,
// silinen cihaz seçili hedeflerden çıkar (hedefi boşalan kural silinir).
func TestAPIMultiProfile(t *testing.T) {
	a, h := v5App(t)
	c := login(h, "", "correct-horse-battery")
	do := func(method, path, body string, want int) {
		t.Helper()
		rec := rqH(h, method, path, []byte(body), c, nil)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
	}
	do("POST", "/api/policies", `{"name":"A","server":"listed","groups":["Aile"]}`, 200)
	do("POST", "/api/policies", `{"name":"B","server":"host","groups":["aile"]}`, 200) // aynı grup: artık izinli
	pa, pb := a.pol[0].ID, a.pol[1].ID
	do("POST", "/api/peers", `{"name":"tel","policies":["`+pa+`","`+pb+`","`+pa+`"]}`, 200)
	do("POST", "/api/peers", `{"name":"lap"}`, 200)
	do("POST", "/api/peers", `{"name":"tv"}`, 200)
	tel, lap, tv := a.peers[0].ID, a.peers[1].ID, a.peers[2].ID
	if !slices.Equal(a.peers[0].Policies, []string{pa, pb}) {
		t.Fatalf("oluştururken profiller (tekil): %v", a.peers[0].Policies)
	}
	ids := `"ids":["` + lap + `","` + tv + `"]`
	do("POST", "/api/peers/bulk", `{`+ids+`,"action":"policies_add","policies":["`+pa+`"]}`, 200)
	do("POST", "/api/peers/bulk", `{`+ids+`,"action":"policies_add","policies":["`+pb+`","`+pa+`"]}`, 200)
	if !slices.Equal(a.peers[1].Policies, []string{pa, pb}) || !slices.Equal(a.peers[2].Policies, []string{pa, pb}) {
		t.Fatalf("toplu ekle: %v %v", a.peers[1].Policies, a.peers[2].Policies)
	}
	do("POST", "/api/peers/bulk", `{`+ids+`,"action":"policies_remove","policies":["`+pa+`"]}`, 200)
	if !slices.Equal(a.peers[1].Policies, []string{pb}) {
		t.Fatalf("toplu çıkar: %v", a.peers[1].Policies)
	}
	do("POST", "/api/peers/bulk", `{`+ids+`,"action":"policies_set","policies":[]}`, 200)
	if a.peers[1].Policies != nil || a.peers[2].Policies != nil {
		t.Fatalf("toplu boş belirle: %v %v", a.peers[1].Policies, a.peers[2].Policies)
	}
	do("POST", "/api/peers/bulk", `{`+ids+`,"action":"policies_set","policies":["yok"]}`, 400)
	// düzenleme: profil listesi değiştirilir; alan yoksa dokunulmaz
	do("PATCH", "/api/peers/"+tel, `{"name":"tel","policies":["`+pb+`"]}`, 200)
	do("PATCH", "/api/peers/"+tel, `{"name":"tel"}`, 200)
	if !slices.Equal(a.peers[0].Policies, []string{pb}) {
		t.Fatalf("düzenleme: %v", a.peers[0].Policies)
	}
	// silinen cihaz: seçili hedeften çıkar; tek hedefi o olan kural silinir
	do("PUT", "/api/policies/"+pa, `{"name":"A","server":"listed","rules":[{"target":"select","devices":["`+lap+`","`+tv+`"],"proto":"any"},{"target":"select","devices":["`+tv+`"],"proto":"icmp"}]}`, 200)
	do("DELETE", "/api/peers/"+tv, "", 200)
	if r := a.pol[0].Rules; len(r) != 1 || !slices.Equal(r[0].Devices, []string{lap}) {
		t.Fatalf("silinen cihaz kurallardan çıkmalı: %+v", r)
	}
}

// Grup değişikliği erişimi değiştirir (grup varsayılan profilleri): kendi türüyle (peer_group) ve etkin profilleri
// anan metinle günlüğe yazılır; toplu grup işlemi de aynı türdedir.
func TestGroupChangeIsAccessEvent(t *testing.T) {
	a, h := v5App(t)
	c := login(h, "", "correct-horse-battery")
	do := func(method, path, body string) {
		t.Helper()
		if rec := rqH(h, method, path, []byte(body), c, nil); rec.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
	}
	do("POST", "/api/policies", `{"name":"A","server":"listed","groups":["Aile"]}`)
	do("POST", "/api/policies", `{"name":"B","server":"host","groups":["aile"]}`)
	do("POST", "/api/peers", `{"name":"tel"}`)
	id := a.peers[0].ID
	last := func() Event { return a.act.evs[len(a.act.evs)-1] }
	do("PATCH", "/api/peers/"+id, `{"name":"tel","group":"Aile"}`)
	if e := last(); e.Kind != "peer_group" || e.Code != "log.peer_group.set" || e.Params["group"] != "Aile" || e.Params["profiles"] != "A, B" {
		t.Fatalf("grup atama olayı: %+v", e)
	}
	if eventGroup("peer_group") != "profil" {
		t.Error("grup olayı erişim (profil) süzgecinde görünmeli")
	}
	do("PATCH", "/api/peers/"+id, `{"name":"tel","group":""}`)
	if e := last(); e.Kind != "peer_group" || e.Code != "log.peer_group.none" || e.Params["old"] != "Aile" || e.Params["profiles"] != "—" {
		t.Fatalf("gruptan çıkarma olayı: %+v", e)
	}
	n := len(a.act.evs)
	do("PATCH", "/api/peers/"+id, `{"name":"tel","note":"x"}`)
	for _, e := range a.act.evs[n:] {
		if e.Kind == "peer_group" {
			t.Fatalf("grup değişmediyse grup olayı yazılmamalı: %+v", e)
		}
	}
	do("POST", "/api/peers/bulk", `{"ids":["`+id+`"],"action":"group","group":"aile"}`)
	if e := last(); e.Kind != "peer_group" || e.Code != "log.peer_bulk.group" {
		t.Fatalf("toplu grup olayı: %+v", e)
	}
}

// Cihaz bir grupla oluşturulunca grubun varsayılan profillerini hemen alır: bu da bir erişim olayıdır (peer_group).
func TestCreateWithGroupIsAccessEvent(t *testing.T) {
	a, h := v5App(t)
	c := login(h, "", "correct-horse-battery")
	for _, b := range []string{`{"name":"A","server":"listed","groups":["Aile"]}`, `{"name":"tel"}`, `{"name":"tab","group":"aile"}`} {
		path := "/api/peers"
		if strings.Contains(b, "server") {
			path = "/api/policies"
		}
		if rec := rqH(h, "POST", path, []byte(b), c, nil); rec.Code != 200 {
			t.Fatalf("%s: %d %s", b, rec.Code, rec.Body)
		}
	}
	var groupEvs []Event
	for _, e := range a.act.evs {
		if e.Kind == "peer_group" {
			groupEvs = append(groupEvs, e)
		}
	}
	if len(groupEvs) != 1 || groupEvs[0].Code != "log.peer_group.set" || groupEvs[0].Params["name"] != "tab" || groupEvs[0].Params["group"] != "aile" || groupEvs[0].Params["profiles"] != "A" {
		t.Fatalf("yalnızca gruplu oluşturma bir grup olayı yazmalı: %+v", groupEvs)
	}
}
