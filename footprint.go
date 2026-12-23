package main

import (
	"os"
	"path/filepath"
)

// Kut'un sunucuda bıraktığı her yol burada tanımlıdır: Hakkında sayfasındaki dosya haritası ve `kut uninstall`
// aynı listeyi kullanır. Yeni bir dosya yazan değişiklik buraya da satır ekler (TestFootprintCoversDataDir).
const (
	unitFile    = "/etc/systemd/system/kut.service"
	unitLink    = "/etc/systemd/system/multi-user.target.wants/kut.service"
	binFile     = "/usr/local/bin/kut"
	sysctlFile  = "/etc/sysctl.d/99-kut.conf"
	rootDir     = "/root"
	removeAlong = "uninstall" // kut uninstall siler
	removePurge = "purge"     // yalnızca kut uninstall -purge siler
	removeNever = "keep"      // Kut silmez, kullanıcı karar verir
)

type footEntry struct {
	Group   string // system | wireguard | data | root
	Key     string // açıklama: foot.<Key>
	Path    string // * içerebilir
	Removed string
}

func wgUnitLink(iface string) string {
	return "/etc/systemd/system/multi-user.target.wants/wg-quick@" + iface + ".service"
}

// dataEntries: veri dizinindeki adlar (glob olabilir) ve açıklama anahtarları.
var dataEntries = [][2]string{
	{"server.json", "server"},
	{"peers.json", "peers"},
	{"policies.json", "policies"},
	{"admin.json", "admin"},
	{"users.json", "users"},
	{"notify.json", "notify"},
	{"maint.json", "maint"},
	{"activity.jsonl", "activity"},
	{"history.json.gz", "history"},
	{"*.bak", "bak"},
	{"backups", "backups"},
	{"logs", "logs"},
	{"backup-schema2-*", "schema_backup"},
	{ufwMarker, "ufw_marker"},
	{socketName, "socket"},
}

// footprint: kurulumun bütün yolları. s sıfır değerliyse WireGuard satırları çıkmaz.
func footprint(data string, s Server) []footEntry {
	out := []footEntry{
		{"system", "bin", binFile, removeAlong},
		{"system", "unit", unitFile, removeAlong},
		{"system", "unit_link", unitLink, removeAlong},
		{"system", "sysctl", sysctlFile, removeAlong},
	}
	if s.Iface != "" {
		out = append(out, footEntry{"wireguard", "wgconf", s.ConfPath, removeAlong}, footEntry{"wireguard", "wg_link", wgUnitLink(s.Iface), removeAlong})
	}
	out = append(out, footEntry{"data", "data", data, removePurge})
	for _, d := range dataEntries {
		out = append(out, footEntry{"data", d[1], filepath.Join(data, d[0]), removePurge})
	}
	return append(out,
		footEntry{"root", "uninstall_backup", rootDir + "/kut-uninstall-*.tar.gz", removeNever},
		footEntry{"root", "device_conf", rootDir + "/*.conf", removeNever})
}

type footView struct {
	Path    string `json:"path"`
	Desc    string `json:"desc"`
	Exists  *bool  `json:"exists"` // null: servisin göremediği yer (/root, systemd ProtectHome)
	Removed string `json:"removed"`
}

type footGroupView struct {
	Title string     `json:"title"`
	Paths []footView `json:"paths"`
}

// footprintView: dosya haritasının Hakkında sayfasındaki hâli. Yalnızca yol, açıklama ve var/yok bilgisi; içerik ya da
// * ile eşleşen dosyaların adları dönmez.
func footprintView(lang, data string, s Server) []footGroupView {
	var out []footGroupView
	last := ""
	for _, e := range footprint(data, s) {
		if e.Group != last {
			out = append(out, footGroupView{Title: T(lang, "foot.group."+e.Group, nil)})
			last = e.Group
		}
		v := footView{Path: e.Path, Desc: T(lang, "foot."+e.Key, nil), Removed: e.Removed}
		if e.Group != "root" {
			_, err := os.Lstat(e.Path)
			ok := err == nil
			if !ok {
				m, _ := filepath.Glob(e.Path)
				ok = len(m) > 0
			}
			v.Exists = &ok
		}
		g := &out[len(out)-1]
		g.Paths = append(g.Paths, v)
	}
	return out
}
