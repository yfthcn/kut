package main

import (
	"os"
	"regexp"
	"testing"
)

// kunye.toml ile main.go aynı sürümü söylemeli; yayın iş akışı etiketi main.go ile karşılaştırır.
func TestKunyeVersion(t *testing.T) {
	b, err := os.ReadFile("kunye.toml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^version = "([^"]+)"$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("kunye.toml: version not found")
	}
	if got := string(m[1]); got != version {
		t.Fatalf("kunye.toml version %q, main.go version %q", got, version)
	}
}
