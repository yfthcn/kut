package main

import (
	"slices"
	"strings"
)

// Komut başvurusu: `kut` yardım metni ve panelin Hakkında sayfası aynı listeden üretilir. Metinler katalogdadır:
// cmdref.<ad>.args (kullanım satırının adından sonrası) ve cmdref.<ad>.desc. TestCommandRefMatchesFlags listedeki
// seçenekleri komutların gerçek bayraklarıyla karşılaştırır.
type cmdRef struct {
	Group  string
	Name   string
	NoRoot bool        // root istemez
	Flags  [][2]string // seçenek, açıklamasının katalog anahtarı (ortak -data ve -lang hariç)
}

var cmdRefs = []cmdRef{
	{Group: "daily", Name: "list"},
	{Group: "daily", Name: "add", Flags: [][2]string{
		{"-name", "cli.flag.add_name"}, {"-note", "cli.flag.add_note"}, {"-ip", "cli.flag.add_ip"}, {"-internet", "cli.flag.add_internet"},
		{"-policy", "cli.flag.add_policy"}, {"-expires", "cli.flag.add_expires"}, {"-o", "cli.flag.add_out"}, {"-no-qr", "cli.flag.add_no_qr"},
	}},
	{Group: "daily", Name: "doctor", Flags: [][2]string{{"-json", "cli.flag.doctor_json"}}},
	{Group: "account", Name: "passwd", Flags: [][2]string{{"-user", "cli.flag.passwd_user"}}},
	{Group: "account", Name: "2fa-off", Flags: [][2]string{{"-user", "totp.flag_user"}}},
	{Group: "backup", Name: "backup", Flags: [][2]string{{"-o", "cli.flag.backup_out"}, {"-encrypt", "cli.flag.backup_encrypt"}}},
	{Group: "backup", Name: "restore", Flags: [][2]string{
		{"-f", "cli.flag.restore_file"}, {"-force", "cli.flag.restore_force"}, {"-endpoint", "cli.flag.restore_endpoint"},
	}},
	{Group: "setup", Name: "install", Flags: [][2]string{
		{"--endpoint", "cmdref.install.endpoint"}, {"--port", "cli.flag.init_port"}, {"--subnet", "cli.flag.init_subnet"},
		{"--iface", "cli.flag.init_iface"}, {"--device", "cmdref.install.device"}, {"--lang", "cmdref.install.lang"}, {"--yes", "cmdref.install.yes"},
	}},
	{Group: "setup", Name: "uninstall", Flags: [][2]string{
		{"-purge", "cli.flag.uninstall_purge"}, {"-yes", "cli.flag.uninstall_yes"}, {"-dry-run", "cli.flag.uninstall_dry_run"},
	}},
	{Group: "setup", Name: "init", Flags: [][2]string{
		{"-endpoint", "cli.flag.init_endpoint"}, {"-port", "cli.flag.init_port"}, {"-subnet", "cli.flag.init_subnet"}, {"-iface", "cli.flag.init_iface"},
		{"-dry-run", "cli.flag.init_dry_run"}, {"-force", "cli.flag.init_force"}, {"-allow-overlap", "cli.flag.init_allow_overlap"},
	}},
	{Group: "setup", Name: "serve", Flags: [][2]string{{"-listen", "cli.flag.serve_listen"}, {"-dry-run", "cli.flag.serve_dry_run"}}},
	{Group: "setup", Name: "version", NoRoot: true},
}

// serviceRefs: Kut'un kendi komutu olmayan, servis yönetimi için gereken systemd komutları (yalnızca Hakkında'da).
var serviceRefs = [][2]string{
	{"sudo systemctl status kut", "cmdref.service.status"},
	{"sudo systemctl restart kut", "cmdref.service.restart"},
	{"sudo journalctl -u kut -n 100", "cmdref.service.logs"},
}

// commandNames: geçerli alt komutlar.
func commandNames() []string {
	out := make([]string, 0, len(cmdRefs))
	for _, c := range cmdRefs {
		out = append(out, c.Name)
	}
	return out
}

// usageText: `kut` yardım metni.
func usageText(lang string) string {
	var b strings.Builder
	b.WriteString(appName + " " + version + " — " + T(lang, "cli.tagline", nil) + "\n\n" + T(lang, "cmdref.usage", nil) + "\n")
	for _, c := range cmdRefs {
		b.WriteString("  " + strings.TrimSpace("kut "+c.Name+" "+T(lang, "cmdref."+c.Name+".args", nil)) + "\n      " + T(lang, "cmdref."+c.Name+".desc", nil) + "\n")
	}
	b.WriteString("\n" + T(lang, "cmdref.common", nil) + "\n" + T(lang, "cmdref.more", nil) + "\n")
	return b.String()
}

type cmdOptView struct {
	Name string `json:"name"`
	Desc string `json:"desc"`
}

type cmdView struct {
	Line    string       `json:"line"`
	Desc    string       `json:"desc"`
	Options []cmdOptView `json:"options,omitempty"`
}

type cmdGroupView struct {
	Title    string    `json:"title"`
	Commands []cmdView `json:"commands"`
}

// commandView: komut başvurusunun Hakkında sayfasındaki hâli.
func commandView(lang string) []cmdGroupView {
	var out []cmdGroupView
	for _, c := range cmdRefs {
		title := T(lang, "cmdref.group."+c.Group, nil)
		i := slices.IndexFunc(out, func(g cmdGroupView) bool { return g.Title == title })
		if i < 0 {
			out = append(out, cmdGroupView{Title: title})
			i = len(out) - 1
		}
		line := strings.TrimSpace("kut " + c.Name + " " + T(lang, "cmdref."+c.Name+".args", nil))
		if !c.NoRoot {
			line = "sudo " + line
		}
		v := cmdView{Line: line, Desc: T(lang, "cmdref."+c.Name+".desc", nil)}
		for _, f := range c.Flags {
			v.Options = append(v.Options, cmdOptView{Name: f[0], Desc: T(lang, f[1], nil)})
		}
		out[i].Commands = append(out[i].Commands, v)
	}
	svc := cmdGroupView{Title: T(lang, "cmdref.group.service", nil)}
	for _, s := range serviceRefs {
		svc.Commands = append(svc.Commands, cmdView{Line: s[0], Desc: T(lang, s[1], nil)})
	}
	return append(out, svc)
}
