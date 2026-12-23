package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Veri biçimi geçişi: şema 2 (v0.4–v0.16) → şema 3 (erişim modeli: seçili hedefler, cihaz başına birden çok profil,
// sunucu kipi). Tek fonksiyon (migrateV2) hem veri dizini açılışında hem yedek geri yüklemesinde kullanılır.
// Veri dizininde önce özgün dosyalar backup-schema2-<zaman>/ altına kopyalanır; geri yüklemede yüklenen dosya zaten
// yedektir, dönüşüm bellekte yapılır.

// migratedFiles: geçişin dokunduğu dosyalar (diğer yedek dosyalarının biçimi değişmedi).
var migratedFiles = []string{"server.json", "peers.json", "policies.json"}

// migNote: geçişin yaptığı bir değişiklik; metni katalogdan (migrate.*) okunan dilde üretilir.
type migNote struct {
	Key    string
	Params map[string]any
}

func (n migNote) text(lang string) string { return T(lang, n.Key, n.Params) }

// schemaOf: server.json'daki şema numarası.
func schemaOf(srv []byte) (int, error) {
	var s struct {
		Schema int `json:"schema"`
	}
	err := json.Unmarshal(srv, &s)
	return s.Schema, err
}

// migrateV2: got içindeki şema-2 dosyalarını yerinde şema 3'e çevirir ve ne yaptığını notlar olarak döndürür.
//   - Peer.policy "p" → policies ["p"] ("" → yok)
//   - Rule {target: device, device: X} → {target: select, devices: [X]}; X artık yoksa kural düşer (notta yazılır)
//   - grup varsayılanı: şema 2'de yalnızca doğrudan profili olmayan üyeye uygulanırdı, şema 3'te doğrudan profillere
//     eklenir. Erişim değişmesin diye doğrudan profilli üyesi olan grup profilin varsayılanlarından çıkar ve profil o
//     grubun profilsiz üyelerine doğrudan atanır (keepGroupDefaults)
//   - her profil server: listed (şema 2'de profilli cihazın sunucu tarafı listeyle sınırlıydı; davranış korunur)
//   - server.json schema: 3
//
// Yarıda kesilen geçişin çevirdiği dosyalar yeniden gelebilir (migrateDir): dolu policies doğrudan atama sayılır ve
// korunur, kipi olan profil ile select kuralları olduğu gibi kalır.
func migrateV2(got map[string][]byte) ([]migNote, error) {
	var srv Server
	if err := json.Unmarshal(got["server.json"], &srv); err != nil {
		return nil, err
	}
	var peers []map[string]json.RawMessage
	if b := got["peers.json"]; len(b) > 0 {
		if err := json.Unmarshal(b, &peers); err != nil {
			return nil, fmt.Errorf("peers.json: %w", err)
		}
	}
	var pols []map[string]json.RawMessage
	if b := got["policies.json"]; len(b) > 0 {
		if err := json.Unmarshal(b, &pols); err != nil {
			return nil, fmt.Errorf("policies.json: %w", err)
		}
	}
	var notes []migNote
	ids := map[string]bool{}
	assigned := 0
	direct := map[string]bool{} // grup anahtarı → doğrudan profili olan (bulunamayan dahil) bir üyesi var
	for _, p := range peers {
		var id, pol, group string
		_ = json.Unmarshal(p["id"], &id)
		_ = json.Unmarshal(p["group"], &group)
		ids[id] = true
		if raw, ok := p["policy"]; ok {
			if err := json.Unmarshal(raw, &pol); err != nil {
				return nil, fmt.Errorf("peers.json: %s: %w", id, err)
			}
			delete(p, "policy")
		}
		var have []string // önceki, yarıda kesilmiş geçişin yazdığı atama
		_ = json.Unmarshal(p["policies"], &have)
		if pol != "" && len(have) == 0 {
			have = []string{pol}
			p["policies"], _ = json.Marshal(have)
		}
		if len(have) > 0 {
			assigned++
			if group != "" {
				direct[groupKey(group)] = true
			}
		}
	}
	notes = append(notes, keepGroupDefaults(peers, pols, direct)...)
	selects := 0
	for _, pol := range pols {
		var name string
		_ = json.Unmarshal(pol["name"], &name)
		var mode string
		_ = json.Unmarshal(pol["server"], &mode)
		if mode != "host" && mode != "listed" {
			pol["server"] = json.RawMessage(`"listed"`)
		}
		var rules []map[string]json.RawMessage
		if raw, ok := pol["rules"]; ok && string(raw) != "null" {
			if err := json.Unmarshal(raw, &rules); err != nil {
				return nil, fmt.Errorf("policies.json: %s: %w", name, err)
			}
		}
		kept := make([]map[string]json.RawMessage, 0, len(rules))
		for i, r := range rules {
			var target, dev string
			_ = json.Unmarshal(r["target"], &target)
			if target == "device" {
				_ = json.Unmarshal(r["device"], &dev)
				if !ids[dev] {
					notes = append(notes, migNote{"migrate.rule_dropped", map[string]any{"policy": name, "n": i + 1, "device": dev}})
					continue
				}
				r["target"] = json.RawMessage(`"select"`)
				r["devices"], _ = json.Marshal([]string{dev})
				delete(r, "device")
				selects++
			}
			kept = append(kept, r)
		}
		pol["rules"], _ = json.Marshal(kept)
	}
	// Tipli yapıdan geçirmek dosyaları güncel biçimde (alan sırası, girinti) yazar ve tanınmayan alanı eler.
	var tp []Peer
	var tl []Policy
	if err := remarshal(peers, &tp); err != nil {
		return nil, err
	}
	if err := remarshal(pols, &tl); err != nil {
		return nil, err
	}
	srv.Schema = 3
	out := map[string]any{"server.json": srv}
	if _, ok := got["peers.json"]; ok {
		out["peers.json"] = tp
	}
	if _, ok := got["policies.json"]; ok {
		if tl == nil {
			tl = []Policy{}
		}
		out["policies.json"] = tl
	}
	for name, v := range out {
		b, err := json.MarshalIndent(v, "", "  ") //nolint:gosec // G117: server.json özel anahtarı taşır; dosya 0600 yazılır
		if err != nil {
			return nil, err
		}
		got[name] = append(b, '\n')
	}
	// Şema 2 sürümlerinde sunucuda yayınlanan (DNAT'lı) servise yalnızca internet izni olan ve özel ağ engeli kapalı
	// cihaz ulaşırdı; KUT-SVC profilsiz cihaza açar.
	var bare []string
	for _, p := range tp {
		if !effectiveAccess(p, tl).Has {
			bare = append(bare, p.Name)
		}
	}
	if len(bare) > 0 {
		notes = append(notes, migNote{"migrate.unprofiled", map[string]any{"devices": strings.Join(bare, ", ")}})
	}
	notes = append(notes, migNote{"migrate.summary", map[string]any{"peers": assigned, "policies": len(tl), "rules": selects}})
	return notes, nil
}

// keepGroupDefaults: direct'te işaretli (doğrudan profilli üyesi olan) her grubu profilin varsayılanlarından çıkarır
// ve profili o grubun doğrudan profili olmayan üyelerine atar. Şema 2'de bir grup tek profilin varsayılanıydı.
func keepGroupDefaults(peers, pols []map[string]json.RawMessage, direct map[string]bool) []migNote {
	var notes []migNote
	for _, pol := range pols {
		var id, name string
		var groups []string
		_ = json.Unmarshal(pol["id"], &id)
		_ = json.Unmarshal(pol["name"], &name)
		if raw, ok := pol["groups"]; !ok || json.Unmarshal(raw, &groups) != nil {
			continue
		}
		kept := make([]string, 0, len(groups))
		for _, g := range groups {
			if !direct[groupKey(g)] {
				kept = append(kept, g)
				continue
			}
			var to []string
			for _, p := range peers {
				var pname, pg string
				_ = json.Unmarshal(p["name"], &pname)
				_ = json.Unmarshal(p["group"], &pg)
				if _, has := p["policies"]; !has && groupKey(pg) == groupKey(g) {
					p["policies"], _ = json.Marshal([]string{id})
					to = append(to, pname)
				}
			}
			devs := strings.Join(to, ", ")
			if devs == "" {
				devs = "—"
			}
			notes = append(notes, migNote{"migrate.group_default", map[string]any{"group": g, "policy": name, "devices": devs}})
		}
		pol["groups"], _ = json.Marshal(kept)
	}
	return notes
}

// migrateWrite: geçişin dosya yazıcısı; testlerde yarıda kesinti için değiştirilir.
var migrateWrite = writeFileAtomic

func remarshal(in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// schema2At: dizindeki server.json okunabilir ve şeması 2 mi. Okunamıyor ya da bozuksa false: hatayı loadApp verir.
func schema2At(dir string) bool {
	b, err := os.ReadFile(serverPath(dir))
	if err != nil {
		return false
	}
	n, err := schemaOf(b)
	return err == nil && n == 2
}

// migrateDir: veri dizinindeki şema-2 veriyi şema 3'e çevirir (başka şemada hiçbir şey yapmaz). Önce özgün dosyalar
// backup-schema2-<zaman>/ altına kopyalanır; yazdıktan sonra dosyalar yeniden okunup sayılar karşılaştırılır.
func migrateDir(dir string) error {
	if !schema2At(dir) {
		return nil
	}
	got := map[string][]byte{}
	for _, name := range migratedFiles {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: veri dizini + sabit dosya adı
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		got[name] = b
	}
	orig := make(map[string][]byte, len(got))
	for k, v := range got {
		orig[k] = slices.Clone(v)
	}
	notes, err := migrateV2(got)
	if err != nil {
		return err
	}
	bk := filepath.Join(dir, "backup-schema2-"+time.Now().UTC().Format("20060102-150405"))
	if err := os.Mkdir(bk, 0o700); err != nil { //nolint:gosec // G703: veri dizini operatörün -data bayrağı + sabit ad
		return err
	}
	for name, b := range orig {
		if err := writeFileAtomic(filepath.Join(bk, name), b); err != nil {
			return err
		}
	}
	// Sıra önemli: yarıda kalırsa şema 2 kalır (server.json en son) ve geçiş aynı sonuçla yeniden çalışır. Cihazlar
	// profillerden önce yazılır: profillerden çıkan grup varsayılanı, üyelere doğrudan atanmış hâliyle diskte olmalı;
	// ters sırada o atama yeniden çalıştırmada kaybolurdu.
	for _, name := range []string{"peers.json", "policies.json", "server.json"} {
		if b, ok := got[name]; ok {
			if err := migrateWrite(filepath.Join(dir, name), b); err != nil {
				return err
			}
		}
	}
	if err := verifyMigrated(dir, orig); err != nil {
		return err
	}
	log.Printf("veri biçimi şema 2'den 3'e geçirildi; özgün dosyalar: %q", bk) //nolint:gosec // G706: yol %q ile kaçışlı
	lang := cliLang(dir)
	for _, n := range notes {
		log.Printf("geçiş: %s", n.text(lang))
	}
	return nil
}

// verifyMigrated: yazılan dosyalar yeniden okunur; şema 3 olmalı, cihaz ve profil sayısı özgünle aynı olmalı.
func verifyMigrated(dir string, orig map[string][]byte) error {
	count := func(b []byte) int {
		var v []json.RawMessage
		_ = json.Unmarshal(b, &v)
		return len(v)
	}
	srvB, err := os.ReadFile(serverPath(dir))
	if err != nil {
		return err
	}
	if n, err := schemaOf(srvB); err != nil || n != 3 {
		return fmt.Errorf("server.json şeması %d", n)
	}
	for _, name := range []string{"peers.json", "policies.json"} {
		o, ok := orig[name]
		if !ok {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: veri dizini + sabit dosya adı
		if err != nil {
			return err
		}
		if count(b) != count(o) {
			return fmt.Errorf("%s: kayıt sayısı %d, özgünde %d", name, count(b), count(o))
		}
	}
	return nil
}
