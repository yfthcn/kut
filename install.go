package main

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Kurulum ve kaldırma. install.sh ile kut.service ikiliye gömülüdür: yayında yalnızca ikili ve SHA256SUMS
// yeterlidir (`sudo ./kut-linux-amd64 install`). install.sh tek başına da çalışır; `--uninstall` ile buradaki
// kaldırma mantığını çağırır, böylece iki yol aynı işi yapar.

//go:embed install.sh kut.service
var installFS embed.FS

// exitCode: alt sürecin çıkış kodu; main bunu ileti yazmadan aynen döndürür (betik iletisini kendisi yazdı).
type exitCode int

func (e exitCode) Error() string { return "exit status " + strconv.Itoa(int(e)) }

// geteuid: testlerde root olmadan da plan yolunu sınamak için değiştirilebilir.
var geteuid = os.Geteuid

// ufwMarker: install.sh WireGuard portu için ufw kuralını kendisi eklediyse veri dizinine yazdığı dosya (içerik:
// port). Kaldırma yalnızca bu dosya varsa o kuralı siler; kullanıcının kendi ufw/Docker kurallarına dokunulmaz.
const ufwMarker = "ufw-port"

func cmdInstall(args []string) error {
	lang := argLang(args)
	if geteuid() != 0 {
		return errors.New(T(lang, "cli.install.need_root", nil))
	}
	dir, err := os.MkdirTemp("", "kut-install-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }() // geçici kopya; silinemezse /tmp temizliği alır
	for _, f := range []struct {
		name string
		mode os.FileMode
	}{{"install.sh", 0o700}, {"kut.service", 0o600}} {
		b, err := installFS.ReadFile(f.name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, f.name), b, f.mode); err != nil {
			return err
		}
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		return errors.New(T(lang, "cli.install.no_bash", map[string]any{"err": err.Error()}))
	}
	cmd := exec.Command(bash, append([]string{filepath.Join(dir, "install.sh")}, args...)...) //nolint:gosec,noctx // G204: gömülü betik, argümanlar root operatörün kendi bayrakları; etkileşimli kurulumun süresi sınırsız
	// BIN_SRC çalışan görüntünün kendisidir (/proc/<pid>/exe): sudo ile başlatılma ile kopyalama arasında diskteki
	// dosya (ör. kullanıcının yazabildiği ~/Downloads'ta) değiştirilse de kurulan, doğrulanıp çalıştırılan ikilidir.
	cmd.Env = append(os.Environ(), "BIN_SRC=/proc/"+strconv.Itoa(os.Getpid())+"/exe", "KUT_INSTALL_CMD=kut install")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return exitCode(ee.ExitCode())
		}
		return err
	}
	return nil
}

// ---- Kaldırma ----

type uninstallPlan struct {
	Data    string   // veri dizini
	Backup  string   // şifreli yedeğin yolu ("" = veri yok, yedek alınmaz)
	Iface   string   // WireGuard arayüzü
	Units   []string // durdurulup devre dışı bırakılacak systemd birimleri
	Files   []string // silinecek dosyalar
	UFWPort int      // >0: Kut kurulumunun eklediği ufw kuralı
	Purge   bool     // veri dizini de silinir
	Root    string   // dosya yollarının ön eki (gerçek kullanımda "/")
	Links   []string // units'in açılış bağlantıları; systemctl disable siler, denetim kalmadığına bakar
	Port    int      // WireGuard portu (ufw izninin denetimi için)
	PubKey  string   // sunucunun açık anahtarı: /root'taki cihaz dosyaları bununla tanınır
}

// planUninstall: kaldırılacakları veri dizinindeki server.json'dan çıkarır. Yalnızca okur. root: dosya yollarının ön
// eki (testlerde geçici dizin; gerçek kullanımda "/").
//
// Sahiplik kanıtı olmadan ortak adlı kaynağa dokunulmaz: server.json okunamazsa (yanlış -data, Kut hiç kurulmamış)
// WireGuard birimi ve yapılandırması plana girmez, çünkü "wg0" başka bir kurulumun tüneli olabilir. Yapılandırma
// dosyası da ancak Kut'un yolunda (ConfPath, /etc/wireguard/<arayüz>.conf ya da dry-run'da veri dizini), düzenli bir
// dosyaysa ve Kut'un yazdığı başlıkla başlıyorsa silinir.
func planUninstall(root, data string, purge bool, now time.Time) uninstallPlan {
	p := uninstallPlan{Data: data, Purge: purge, Root: root, Links: []string{filepath.Join(root, unitLink)}}
	p.Units = []string{"kut"}
	p.Files = []string{
		filepath.Join(root, unitFile),
		filepath.Join(root, binFile),
		filepath.Join(root, sysctlFile),
	}
	var s Server
	if err := loadJSON(serverPath(data), &s); err == nil && ifaceRe.MatchString(s.Iface) {
		p.Backup = filepath.Join(root, rootDir, "kut-uninstall-"+now.Format("20060102-150405")+".tar.gz")
		p.Iface, p.Port, p.PubKey = s.Iface, s.Port, s.PublicKey
		p.Links = append(p.Links, filepath.Join(root, wgUnitLink(s.Iface)))
		p.Units = append(p.Units, "wg-quick@"+p.Iface)
		conf := filepath.Clean(s.ConfPath)
		if conf == wgConfPath(p.Iface) || filepath.Dir(conf) == filepath.Clean(data) {
			if f := filepath.Join(root, conf); kutManaged(f) {
				p.Files = append(p.Files, f)
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(data, ufwMarker)); err == nil { //nolint:gosec // G304: veri dizini root operatörün bayrağı
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 && n < 65536 {
			p.UFWPort = n
		}
	}
	return p
}

// kutManaged: dosya düzenli bir dosya (bağlantı değil) ve renderServerConf'un yazdığı başlıkla başlıyor.
func kutManaged(path string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path) //nolint:gosec // G304: yol yukarıda Kut'un yapılandırma yollarıyla sınırlandı
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, len(confHeader))
	n, _ := f.Read(head)
	return string(head[:n]) == confHeader
}

// text: planın okunur hâli (onaydan önce ve -dry-run'da yazılır).
func (p uninstallPlan) text(lang string) string {
	var b strings.Builder
	line := func(key string, params map[string]any) { b.WriteString("  - " + T(lang, key, params) + "\n") }
	b.WriteString(T(lang, "cli.uninstall.plan_head", nil) + "\n")
	if p.Backup != "" {
		line("cli.uninstall.step_backup", map[string]any{"path": p.Backup})
	} else {
		line("cli.uninstall.step_no_backup", map[string]any{"data": p.Data})
	}
	line("cli.uninstall.step_units", map[string]any{"units": strings.Join(p.Units, ", ")})
	line("cli.uninstall.step_firewall", nil)
	if p.UFWPort > 0 {
		line("cli.uninstall.step_ufw", map[string]any{"port": p.UFWPort})
	} else {
		line("cli.uninstall.step_no_ufw", nil)
	}
	line("cli.uninstall.step_files", nil)
	for _, f := range p.Files {
		b.WriteString("      " + f + "\n")
	}
	line("cli.uninstall.step_reload", nil)
	if p.Purge {
		line("cli.uninstall.step_purge", map[string]any{"data": p.Data})
	} else {
		line("cli.uninstall.step_keep", map[string]any{"data": p.Data})
	}
	b.WriteString(T(lang, "cli.uninstall.forward_note", nil) + "\n")
	return b.String()
}

func cmdUninstall(args []string) error {
	lang := argLang(args)
	fs, data := langFlags("uninstall", lang)
	purge := fs.Bool("purge", false, T(lang, "cli.flag.uninstall_purge", nil))
	yes := fs.Bool("yes", false, T(lang, "cli.flag.uninstall_yes", nil))
	dry := fs.Bool("dry-run", false, T(lang, "cli.flag.uninstall_dry_run", nil))
	if err := fs.Parse(args); err != nil {
		return err
	}
	d := filepath.Clean(*data)
	if *purge { // yazım hatası (ör. -data /var) bir sistem dizinini silmesin: yalnızca gerçek bir Kut veri dizini
		if _, err := os.Stat(serverPath(d)); err != nil || !filepath.IsAbs(d) || d == "/" {
			return errors.New(T(lang, "cli.uninstall.bad_data", map[string]any{"data": *data}))
		}
	}
	p := planUninstall("/", d, *purge, time.Now())
	fmt.Print(p.text(lang))
	if *dry {
		fmt.Println(T(lang, "cli.uninstall.dry_run", nil))
		return nil
	}
	if geteuid() != 0 {
		return errors.New(T(lang, "cli.uninstall.need_root", nil))
	}
	if !*yes {
		if !isTerminal(os.Stdin) {
			return errors.New(T(lang, "cli.uninstall.need_yes", nil))
		}
		fmt.Fprint(os.Stderr, T(lang, "cli.uninstall.confirm", nil)+" ")
		ans, _ := stdin.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "e" && a != "yes" && a != "evet" {
			fmt.Println(T(lang, "cli.uninstall.aborted", nil))
			return nil
		}
	}
	return p.run(lang)
}

// run: planı uygular. Yedek alınamazsa hiçbir şey silinmez; sonraki adımlar hataya dayanıklıdır (yarım kalmış bir
// kurulumda da çalışsın), uyarıları yazılır.
func (p uninstallPlan) run(lang string) error {
	if p.Backup != "" {
		pass, err := cliBackupPass(lang, true)
		if err != nil {
			return err
		}
		blob, _, err := buildBackup(p.Data)
		if err != nil {
			return err
		}
		if blob, err = encryptBackup(blob, pass); err != nil {
			return err
		}
		f, err := os.OpenFile(p.Backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(blob); err != nil {
			_ = f.Close()
			_ = os.Remove(p.Backup)
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Println(T(lang, "cli.uninstall.backup_written", map[string]any{"path": p.Backup}))
	}
	warn := func(step string, err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, T(lang, "cli.uninstall.warn", map[string]any{"step": step, "err": err.Error()}))
		}
	}
	for _, u := range p.Units {
		// wg-quick durunca PostDown iskeleti ve zincirleri zaten kaldırır; aşağıdaki temizlik geride kalanlar için.
		_, err := run(30*time.Second, "systemctl", "disable", "--now", u)
		warn("systemctl disable --now "+u, err)
	}
	// Arayüz hâlâ açıksa (birim dışından `wg-quick up` ile açılmış olabilir) iskeletin DROP kuralları sökülmez:
	// host'un FORWARD politikası ACCEPT ise cihazlar sınırsız yönlendirilirdi. Önce kapatmayı dener.
	ifaceUp := func() bool {
		_, err := run(5*time.Second, "wg", "show", p.Iface, "public-key")
		return p.Iface != "" && err == nil
	}
	if ifaceUp() {
		_, err := run(30*time.Second, "wg-quick", "down", p.Iface)
		warn("wg-quick down "+p.Iface, err)
	}
	if ifaceUp() {
		fmt.Fprintln(os.Stderr, T(lang, "cli.uninstall.iface_up", map[string]any{"iface": p.Iface}))
	} else {
		for _, f := range []struct {
			fn  iptFn
			bin string
		}{{ipt, "iptables"}, {ipt6, "ip6tables"}} {
			if _, err := exec.LookPath(f.bin); err == nil {
				removeKutFirewall(f.fn)
			}
		}
	}
	if p.UFWPort > 0 {
		if _, err := exec.LookPath("ufw"); err == nil {
			_, err := run(15*time.Second, "ufw", "delete", "allow", strconv.Itoa(p.UFWPort)+"/udp")
			warn("ufw delete allow", err)
		}
		_ = os.Remove(filepath.Join(p.Data, ufwMarker))
	}
	for _, f := range p.Files {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			warn("rm "+f, err)
		}
	}
	_, err := run(30*time.Second, "systemctl", "daemon-reload")
	warn("systemctl daemon-reload", err)
	if p.Purge {
		warn("rm -r "+p.Data, os.RemoveAll(p.Data))
	}
	return p.report(lang, os.Stdout, p.leftovers(lang))
}

// report: denetimin sonucunu yazar. Silinmesi gereken bir şey kaldıysa hata döner (çıkış kodu 1); bilerek bırakılanlar
// her durumda listelenir.
func (p uninstallPlan) report(lang string, w io.Writer, left []string) error {
	list := func(head string, items []string) {
		if len(items) == 0 {
			return
		}
		_, _ = fmt.Fprintln(w, "\n"+T(lang, head, nil))
		for _, it := range items {
			_, _ = fmt.Fprintln(w, "  - "+it)
		}
	}
	if len(left) == 0 {
		_, _ = fmt.Fprintln(w, T(lang, "cli.uninstall.done", nil), T(lang, "cli.uninstall.verified", nil))
	}
	list("cli.uninstall.left_head", left)
	list("cli.uninstall.kept_head", p.kept(lang))
	if len(left) > 0 {
		return errors.New(T(lang, "cli.uninstall.left_err", map[string]any{"n": len(left)}))
	}
	return nil
}

// leftovers: planın silmesi gereken ama hâlâ duran her şey. Denetlenemeyen kalem de listeye girer: bakılamayan yer
// "temiz" sayılmaz.
func (p uninstallPlan) leftovers(lang string) []string {
	left := p.leftFiles()
	unchecked := func(what string, err error) {
		left = append(left, T(lang, "cli.uninstall.unchecked", map[string]any{"what": what, "err": err.Error()}))
	}
	for _, u := range p.Units {
		out, err := run(5*time.Second, "systemctl", "show", "-p", "ActiveState", "--value", u)
		switch st := strings.TrimSpace(string(out)); {
		case err != nil:
			unchecked(u, err)
		case st != "inactive" && st != "failed":
			left = append(left, T(lang, "cli.uninstall.left_unit", map[string]any{"unit": u, "state": st}))
		}
	}
	if p.Iface == "" { // server.json yok: WireGuard'a dokunulmadı; Kut'un yazdığı bir yapılandırma duruyorsa söylenir
		confs, _ := filepath.Glob(filepath.Join(p.Root, wgConfPath("*")))
		for _, f := range confs {
			if kutManaged(f) {
				left = append(left, T(lang, "cli.uninstall.left_wg", map[string]any{"path": f, "data": p.Data}))
			}
		}
	} else {
		if _, err := net.InterfaceByName(p.Iface); err == nil {
			left = append(left, T(lang, "cli.uninstall.left_iface", map[string]any{"iface": p.Iface}))
		}
	}
	for _, f := range []struct {
		fn          iptFn
		bin, family string
	}{{ipt, "iptables", "IPv4"}, {ipt6, "ip6tables", "IPv6"}} {
		if _, err := exec.LookPath(f.bin); err != nil {
			continue
		}
		if f.family == "IPv6" {
			if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
				continue // çekirdekte IPv6 kapalı: kural da olamaz
			}
		}
		rules, err := kutRules(f.fn)
		for _, r := range rules {
			left = append(left, T(lang, "cli.uninstall.left_rule", map[string]any{"family": f.family, "rule": r}))
		}
		if err != nil {
			unchecked(f.bin, err)
		}
	}
	if p.UFWPort > 0 { // Kut yalnızca "port/udp" kuralını ekler; protokolsüz "port" kuralı kullanıcınındır
		rules, err := ufwRules(p.UFWPort)
		if err != nil {
			unchecked("ufw", err)
		} else if own := strconv.Itoa(p.UFWPort) + "/udp"; slices.Contains(rules, own) {
			left = append(left, T(lang, "cli.uninstall.left_ufw", map[string]any{"rule": own}))
		}
	}
	return left
}

// leftFiles: silinmesi gereken dosya, bağlantı ve (-purge) veri dizininden hâlâ duranlar.
func (p uninstallPlan) leftFiles() []string {
	paths := slices.Concat(p.Files, p.Links)
	if p.Purge {
		paths = append(paths, p.Data)
	}
	return slices.DeleteFunc(paths, func(f string) bool {
		_, err := os.Lstat(f)
		return errors.Is(err, os.ErrNotExist)
	})
}

// kept: Kut'un bilerek silmediği ve kullanıcının bilmesi gereken yerler.
func (p uninstallPlan) kept(lang string) []string {
	var out []string
	add := func(key, path string) {
		out = append(out, T(lang, "cli.uninstall."+key, map[string]any{"path": path}))
	}
	exists := func(f string) bool { _, err := os.Lstat(f); return err == nil }
	if !p.Purge && exists(serverPath(p.Data)) { // yalnızca gerçek bir Kut veri dizini: yanlış -data için silme komutu önerilmez
		add("kept_data", p.Data)
	}
	if p.Iface != "" {
		if f := filepath.Join(p.Root, wgConfPath(p.Iface)); !slices.Contains(p.Files, f) && exists(f) {
			add("kept_conf", f)
		}
	}
	if p.Backup != "" && exists(p.Backup) {
		add("kept_backup", p.Backup)
	}
	old, _ := filepath.Glob(filepath.Join(p.Root, rootDir, "kut-*"))
	for _, f := range old {
		if f != p.Backup {
			add("kept_old", f)
		}
	}
	confs, _ := filepath.Glob(filepath.Join(p.Root, rootDir, "*.conf"))
	for _, f := range confs {
		if !slices.Contains(old, f) && p.PubKey != "" && fileContains(f, p.PubKey) {
			add("kept_device", f)
		}
	}
	if p.Port > 0 {
		rules, err := ufwRules(p.Port)
		if err != nil {
			out = append(out, T(lang, "cli.uninstall.unchecked", map[string]any{"what": "ufw", "err": err.Error()}))
		}
		for _, r := range rules {
			if p.UFWPort != p.Port || r != strconv.Itoa(p.Port)+"/udp" { // Kut'un kendi kuralı leftovers'ta denetlenir
				out = append(out, T(lang, "cli.uninstall.kept_ufw", map[string]any{"rule": r}))
			}
		}
	}
	return append(out, T(lang, "cli.uninstall.kept_pkgs", nil))
}

// fileContains: küçük (≤64 KB), düzenli bir dosyada metin arar; bağlantı izlenmez.
func fileContains(path, sub string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return false
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: /root/*.conf, root operatörün kendi dosyaları; içerik yazdırılmaz
	return err == nil && strings.Contains(string(b), sub)
}

// ufwRules: ufw'ye port için eklenmiş izinler, yazıldıkları biçimde ("51820/udp" ya da "51820"); ufw kapalıyken de
// eklenmiş kuralları gösterir. ufw kurulu değilse boş döner.
func ufwRules(port int) ([]string, error) {
	if _, err := exec.LookPath("ufw"); err != nil {
		return nil, nil //nolint:nilerr // ufw yok: izin de yok
	}
	out, err := run(15*time.Second, "ufw", "show", "added")
	if err != nil {
		return nil, err
	}
	return ufwAdded(string(out), port), nil
}

func ufwAdded(out string, port int) []string {
	var rules []string
	n := strconv.Itoa(port)
	for l := range strings.Lines(out) {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "ufw" && f[1] == "allow" && (f[2] == n || f[2] == n+"/udp") && (len(f) == 3 || f[3] == "comment") {
			rules = append(rules, f[2])
		}
	}
	return rules
}

// kutRules: filter ve nat tablolarında Kut'a ait (KUT-* zinciri ya da kut: etiketi) kalan satırlar.
func kutRules(ipt iptFn) ([]string, error) {
	var left []string
	for _, table := range []string{"filter", "nat"} {
		out, err := ipt(table, "-S")
		if err != nil {
			if strings.Contains(err.Error(), "does not exist") {
				continue // çekirdekte bu tablo yok (ör. IPv6 nat): kural da olamaz
			}
			return left, err
		}
		for l := range strings.Lines(string(out)) {
			if l = strings.TrimSpace(l); strings.Contains(l, "KUT-") || strings.Contains(l, "kut:") {
				left = append(left, l)
			}
		}
	}
	return left, nil
}

// removeKutFirewall: Kut'un iskelet kurallarını ve KUT-* zincirlerini kaldırır. İskelet kuralları -S çıktısından
// bulunur: KUT-* zincirine atlayan ya da kut: etiketli her kural silinir. Yalnızca Kut'un kendi kurallarına dokunur.
func removeKutFirewall(ipt iptFn) {
	for _, g := range []struct{ table, chain string }{{"filter", "FORWARD"}, {"filter", "INPUT"}, {"nat", "POSTROUTING"}} {
		out, err := ipt(g.table, "-S", g.chain)
		if err != nil {
			continue
		}
		for _, r := range slices.Backward(ruleLines(out, g.chain)) {
			j := slices.Index(r, "-j")
			if (j >= 0 && j+1 < len(r) && strings.HasPrefix(r[j+1], "KUT-")) || strings.HasPrefix(ruleTag(r), "kut:") {
				_, _ = ipt(g.table, append([]string{"-D", g.chain}, r...)...)
			}
		}
	}
	for _, c := range filterChains {
		_, _ = ipt("filter", "-F", c)
		_, _ = ipt("filter", "-X", c)
	}
	_, _ = ipt("nat", "-F", chainNat)
	_, _ = ipt("nat", "-X", chainNat)
}
