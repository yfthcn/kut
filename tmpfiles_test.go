package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Elektrik kesintisi gibi yarıda kalan writeFileAtomic'in geçici dosyası açılışta silinir; adı benzeyen her şey
// (başka dosya, dizin, bağlantı, alt dizindeki dosya) kalır.
func TestServeRemovesOrphanedTmpFiles(t *testing.T) {
	dir := initDir(t)
	var gone, keep []string
	add := func(l *[]string, name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		*l = append(*l, p)
		return p
	}
	// Gerçek desen: writeFileAtomic'in kullandığı os.CreateTemp'ten alınır.
	f, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	gone = append(gone, f.Name())
	add(&gone, ".tmp-0")
	add(&gone, ".tmp-4294967295")
	for _, n := range []string{".tmp-", ".tmp-abc", ".tmp-12a", ".tmp-12.json", "x.tmp-12", "tmp-12", ".tmp-12345678901", ".tmp-1\n"} {
		add(&keep, n)
	}
	target := add(&keep, "hedef.json")
	link := filepath.Join(dir, ".tmp-222")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{".tmp-111", "alt"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	add(&keep, "alt/.tmp-333")
	if err := os.Mkdir(filepath.Join(dir, "backups"), 0o700); err != nil {
		t.Fatal(err)
	}
	add(&gone, "backups/.tmp-444")
	add(&keep, "backups/kut-yedek-1.tar.gz")
	old := time.Now().Add(-2 * time.Minute)
	for _, p := range slices.Concat(gone, keep) {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	add(&keep, ".tmp-555") // yeni: başka bir kut komutu şu an yazıyor olabilir
	keep = append(keep, link, filepath.Join(dir, ".tmp-111"), serverPath(dir))

	if err := cmdServe([]string{"-data", dir, "-dry-run", "-listen", "127.0.0.1:99999"}); err == nil {
		t.Fatal("geçersiz port reddedilmeli") // sunucu açılmadan döner; temizlik ondan öncedir
	}
	for _, p := range gone {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("silinmeliydi: %q", p)
		}
	}
	for _, p := range keep {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("kalmalıydı: %q: %v", p, err)
		}
	}
}
