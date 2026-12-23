package main

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Başvurudaki seçenekler komutların gerçek bayraklarıyla aynı olmalı: `kut KOMUT -h` çıktısı ve install.sh okunur.
func TestCommandRefMatchesFlags(t *testing.T) {
	cliEnv(t, nil)
	run := map[string]func([]string) error{
		"init": cmdInit, "passwd": cmdPasswd, "serve": cmdServe, "add": cmdAdd, "list": cmdList, "doctor": cmdDoctor,
		"2fa-off": cmd2FAOff, "backup": cmdBackup, "restore": cmdRestore, "uninstall": cmdUninstall,
	}
	re := regexp.MustCompile(`(?m)^  (-[a-z0-9-]+)`)
	for _, c := range cmdRefs {
		var got []string
		for _, f := range c.Flags {
			got = append(got, f[0])
		}
		var want []string
		switch fn := run[c.Name]; {
		case fn != nil:
			out := captureOut(t, &os.Stderr, func() { _ = fn([]string{"-h"}) })
			for _, m := range re.FindAllStringSubmatch(out, -1) {
				if m[1] != "-data" && m[1] != "-lang" {
					want = append(want, m[1])
				}
			}
			if !strings.Contains(out, "-data") {
				t.Errorf("%s: yardım okunamadı:\n%s", c.Name, out)
			}
		case c.Name == "install":
			b, err := os.ReadFile("install.sh")
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range regexp.MustCompile(`(?m)^    (--[a-z]+)(\|-y)?\)`).FindAllStringSubmatch(string(b), -1) {
				want = append(want, m[1])
			}
		case c.Name != "version":
			t.Errorf("%s: testte karşılığı yok", c.Name)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: başvuru %v, gerçek %v", c.Name, got, want)
		}
		for _, l := range langs { // kullanım satırında her seçenek geçer
			args := T(l, "cmdref."+c.Name+".args", nil)
			for _, f := range got {
				if !regexp.MustCompile(`(^|[\s\[])` + regexp.QuoteMeta(f) + `($|[\s\]])`).MatchString(args) {
					t.Errorf("%s/%s: kullanım satırında %s yok: %s", l, c.Name, f, args)
				}
			}
		}
		delete(run, c.Name)
	}
	if len(run) > 0 {
		t.Errorf("başvuruda olmayan komutlar: %v", slices.Collect(maps.Keys(run)))
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range commands {
		if !strings.Contains(string(src), `case "`+n+`"`) {
			t.Errorf("main() %s komutunu tanımıyor", n)
		}
	}
}

// Hakkında verisinde çevrilmemiş anahtar kalmaz.
func TestReferenceTextsTranslated(t *testing.T) {
	s := Server{Iface: "wg0", ConfPath: "/etc/wireguard/wg0.conf"}
	bad := func(l, s string) {
		if s == "" || strings.HasPrefix(s, "cmdref.") || strings.HasPrefix(s, "foot.") || strings.HasPrefix(s, "cli.") || strings.HasPrefix(s, "totp.") {
			t.Errorf("%s: çevrilmemiş metin %q", l, s)
		}
	}
	for _, l := range langs {
		for _, g := range commandView(l) {
			bad(l, g.Title)
			for _, c := range g.Commands {
				bad(l, c.Desc)
				for _, o := range c.Options {
					bad(l, o.Desc)
				}
			}
		}
		for _, g := range footprintView(l, t.TempDir(), s) {
			bad(l, g.Title)
			for _, p := range g.Paths {
				bad(l, p.Desc)
			}
		}
		if strings.Contains(usageText(l), "cmdref.") {
			t.Errorf("%s: yardım metninde çevrilmemiş anahtar", l)
		}
	}
}

// Kaynakta veri dizinine yazılan her ad dosya haritasında olmalı.
func TestFootprintCoversDataDir(t *testing.T) {
	names := slices.Clone(backupFiles)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`filepath\.Join\((?:dir|a\.dataDir|data|d|p\.Data), "([^"]+)"`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if m[1] != "install.sh" { // geçici kurulum dizini
				names = append(names, m[1])
			}
		}
	}
	if len(names) < 12 {
		t.Fatalf("kaynak taraması çalışmıyor: %v", names)
	}
	for _, n := range names {
		if strings.HasSuffix(n, "-") {
			n += "x"
		}
		if !slices.ContainsFunc(dataEntries, func(e [2]string) bool { ok, _ := filepath.Match(e[0], n); return ok }) {
			t.Errorf("%s dosya haritasında yok (footprint.go)", n)
		}
	}
}

func TestFootprintViewExists(t *testing.T) {
	dir := initDir(t)
	if err := os.WriteFile(filepath.Join(dir, "peers.json.bak"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var s Server
	if err := loadJSON(serverPath(dir), &s); err != nil {
		t.Fatal(err)
	}
	got := map[string]footView{}
	for _, g := range footprintView("en", dir, s) {
		for _, p := range g.Paths {
			got[p.Path] = p
		}
	}
	for p, want := range map[string]bool{dir: true, filepath.Join(dir, "server.json"): true, filepath.Join(dir, "*.bak"): true, filepath.Join(dir, "users.json"): false} {
		if e := got[p].Exists; e == nil || *e != want {
			t.Errorf("%s: exists=%v, beklenen %v", p, e, want)
		}
	}
	if p := got[rootDir+"/*.conf"]; p.Exists != nil || p.Removed != removeNever {
		t.Errorf("/root görünmez ve Kut silmez: %+v", p)
	}
}

// Denetim: silinmeyen her şey bulunur ve hata döner; bilerek bırakılanlar ayrı listelenir.
func TestUninstallLeftoversAndKept(t *testing.T) {
	root, data := t.TempDir(), t.TempDir()
	write := func(p, s string) string {
		t.Helper()
		f := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	unit := write(unitFile, "x")
	link := filepath.Join(root, unitLink)
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent", link); err != nil { // kopuk bağlantı da kalıntıdır
		t.Fatal(err)
	}
	backup := write("root/kut-uninstall-1.tar.gz", "x")
	old := write("root/kut-0.17.1", "x")
	device := write("root/phone.conf", "[Peer]\nPublicKey = SRVPUB\n")
	other := write("root/other.conf", "x")
	foreign := write("etc/wireguard/wg0.conf", "[Interface]\n")
	if err := os.WriteFile(serverPath(data), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := uninstallPlan{Root: root, Data: data, Backup: backup, Iface: "wg0", PubKey: "SRVPUB",
		Files: []string{unit, filepath.Join(root, binFile)}, Links: []string{link}}

	if got := p.leftFiles(); !slices.Equal(got, []string{unit, link}) {
		t.Errorf("kalanlar: %q", got)
	}
	kept := strings.Join(p.kept("en"), "\n")
	for _, w := range []string{data + " — your data", backup + " — the encrypted", old + " — older", device + " — contains a device’s PRIVATE KEY", foreign + " — this file was not written by Kut"} {
		if !strings.Contains(kept, w) {
			t.Errorf("bırakılanlarda %q yok:\n%s", w, kept)
		}
	}
	if strings.Contains(kept, other) {
		t.Errorf("Kut'la ilgisiz dosya listelenmemeli:\n%s", kept)
	}
	p.Purge = true
	if got := p.leftFiles(); !slices.Contains(got, data) {
		t.Errorf("-purge sonrası veri dizini kalıntı sayılmalı: %q", got)
	}
	var b strings.Builder
	if err := p.report("en", &b, p.leftFiles()); err == nil || !strings.HasPrefix(err.Error(), "3 items") || !strings.Contains(b.String(), unit) || strings.Contains(b.String(), "has been removed") {
		t.Errorf("kalıntı varken hata dönmeli: %v\n%s", err, b.String())
	}
	b.Reset()
	if err := p.report("en", &b, nil); err != nil || !strings.Contains(b.String(), "nothing is left") {
		t.Errorf("temiz sonuç: %v\n%s", err, b.String())
	}
}

func TestUfwAdded(t *testing.T) {
	out := "Added user rules (see 'ufw status' for running firewall):\nufw allow 22/tcp\nufw allow 51820/udp comment 'wg'\nufw allow 51820\nufw allow from 10.0.0.1\n"
	if got := ufwAdded(out, 51820); !slices.Equal(got, []string{"51820/udp", "51820"}) {
		t.Errorf("%q", got)
	}
	if got := slices.Concat(ufwAdded(out, 5182), ufwAdded(out, 22)); len(got) != 0 {
		t.Errorf("ilgisiz port: %q", got)
	}
}

// Sahte systemctl ve ufw ile: bakılamayan yer temiz sayılmaz, kullanıcının protokolsüz ufw kuralı Kut'un kalıntısı değildir.
func TestUninstallLeftoversCommands(t *testing.T) {
	bin, root, data := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+":/bin") // /bin yalnızca sh için; iptables /usr/sbin'dedir
	stub := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // G306: test betiği çalıştırılabilir olmalı
			t.Fatal(err)
		}
	}
	for _, n := range []string{"iptables", "ip6tables"} {
		stub(n, "exit 0")
	}
	p := uninstallPlan{Root: root, Data: data, Iface: "kutyok0", Units: []string{"kut"}, UFWPort: 51820, Port: 51820}
	for _, c := range []struct {
		name, systemctl, ufw string
		want                 []string
	}{
		{"temiz", "echo inactive", "echo 'ufw allow 51820'", nil},
		{"failed durmuş sayılır", "echo failed", "", nil},
		{"kapanıyor", "echo deactivating", "", []string{"kut is still up (state: deactivating)"}},
		{"systemd'ye ulaşılamıyor", "echo no bus >&2; exit 1", "", []string{"could not be checked (kut)"}},
		{"ufw kuralı duruyor", "echo inactive", "echo 'ufw allow 51820/udp'", []string{"ufw rule: 51820/udp"}},
		{"ufw bozuk", "echo inactive", "exit 1", []string{"could not be checked (ufw)"}},
	} {
		stub("systemctl", c.systemctl)
		stub("ufw", c.ufw)
		got := p.leftovers("en")
		if len(got) != len(c.want) || len(got) == 1 && !strings.Contains(got[0], c.want[0]) {
			t.Errorf("%s: %q, beklenen %q", c.name, got, c.want)
		}
	}
	// Port sonradan değiştiyse yeni portun izni bilerek bırakılanlarda çıkar.
	stub("ufw", "echo 'ufw allow 443/udp'")
	p.Port = 443
	if k := strings.Join(p.kept("en"), "\n"); !strings.Contains(k, "sudo ufw delete allow 443/udp") {
		t.Errorf("değişen port:\n%s", k)
	}
	// Yanlış -data: Kut verisi olmayan dizin için silme komutu önerilmez.
	if k := strings.Join(p.kept("en"), "\n"); strings.Contains(k, "rm -r") {
		t.Errorf("Kut dizini olmayan yer için rm önerildi:\n%s", k)
	}
	// server.json yok ama Kut'un yapılandırması duruyor: temiz denmez.
	conf := filepath.Join(root, wgConfPath("wg0"))
	if err := os.MkdirAll(filepath.Dir(conf), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte(confHeader+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stub("systemctl", "echo inactive")
	if got := (uninstallPlan{Root: root, Data: data, Units: []string{"kut"}}).leftovers("en"); len(got) != 1 || !strings.Contains(got[0], conf) {
		t.Errorf("sahipsiz WireGuard yapılandırması: %q", got)
	}
}

func TestKutRules(t *testing.T) {
	ours := `-A INPUT -d 10.77.0.1/32 -m comment --comment "kut:skel:in-panel" -j DROP`
	fn := func(table string, _ ...string) ([]byte, error) {
		if table == "nat" {
			return nil, os.ErrPermission
		}
		return []byte("-P INPUT ACCEPT\n-N KUT-PEERS\n" + ours + "\n-A INPUT -j ufw-user-input\n"), nil
	}
	got, err := kutRules(fn)
	if err == nil || !slices.Equal(got, []string{"-N KUT-PEERS", ours}) {
		t.Errorf("%q %v", got, err)
	}
}
