package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"qgmaj/maj"
)

func key(t *testing.T, b byte) ed25519.PrivateKey {
	k, err := maj.KeyFromSeed(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// version écrit un dossier « version » : un faux exe de 1,5 Mo qui contient (ou non) la clé.
func version(t *testing.T, v string, k ed25519.PrivateKey, withKey bool) string {
	dir := t.TempDir()
	exe := bytes.Repeat([]byte{'x'}, 3<<19)
	if withKey {
		exe = append(exe, []byte("cle="+base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))+v)...)
	}
	for name, data := range map[string][]byte{"QG.exe": exe, "version.txt": []byte(v + "\n"), "notes.txt": []byte("Nouveautés de " + v)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// serve publie un dossier de site comme le ferait GitHub Pages (404 s'il est vide).
func serve(t *testing.T, site *string) string {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *site == "" {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(*site, filepath.Base(r.URL.Path)))
	}))
	t.Cleanup(srv.Close)
	old := client
	client = srv.Client()
	t.Cleanup(func() { client = old })
	return srv.URL + "/"
}

func TestPreparerEtVerifier(t *testing.T) {
	k := key(t, 1)
	pub := k.Public().(ed25519.PublicKey)
	live := ""
	base := serve(t, &live)
	retries, pause = 1, 0

	// Site vide : refusé sans « première publication », accepté avec.
	if _, err := prepare(k, version(t, "1.1.0", k, true), t.TempDir(), base, false); err == nil {
		t.Fatal("site vide accepté sans première publication")
	}
	site1 := t.TempDir()
	if v, err := prepare(k, version(t, "1.1.0", k, true), site1, base, true); err != nil || v != "1.1.0" {
		t.Fatalf("première publication : %v %v", v, err)
	}
	raw, _ := os.ReadFile(filepath.Join(site1, "stable.json"))
	if m, err := maj.Verify(raw, pub); err != nil || m.File != "QG-1.1.0.exe" || m.Notes != "Nouveautés de 1.1.0" {
		t.Fatalf("manifeste : %+v %v", m, err)
	}
	for _, f := range []string{"QG.exe", "QG-1.1.0.exe", "index.html"} {
		if _, err := os.Stat(filepath.Join(site1, f)); err != nil {
			t.Errorf("%s absent", f)
		}
	}
	live = site1
	if err := verifyOnline(pub, base+"stable.json", "1.1.0"); err != nil {
		t.Fatalf("vérification en ligne : %v", err)
	}
	if err := verifyOnline(pub, base+"stable.json", "1.2.0"); err == nil {
		t.Fatal("vérification d'une version absente acceptée")
	}

	// Exe sans la clé, version identique ou plus ancienne : refusés.
	if _, err := prepare(k, version(t, "1.2.0", k, false), t.TempDir(), base, false); err == nil {
		t.Fatal("exe sans clé publique accepté")
	}
	for _, v := range []string{"1.1.0", "1.0.9"} {
		if _, err := prepare(k, version(t, v, k, true), t.TempDir(), base, false); err == nil {
			t.Fatalf("version %s acceptée alors que 1.1.0 est en ligne", v)
		}
	}

	// Version suivante : la précédente reste téléchargeable.
	site2 := t.TempDir()
	if _, err := prepare(k, version(t, "1.2.0", k, true), site2, base, false); err != nil {
		t.Fatalf("1.2.0 : %v", err)
	}
	if _, err := os.Stat(filepath.Join(site2, "QG-1.1.0.exe")); err != nil {
		t.Error("version précédente absente du site")
	}

	// Version en ligne signée par une autre clé : refusée, sauf première publication voulue.
	other := key(t, 2)
	if _, err := prepare(other, version(t, "1.3.0", other, true), t.TempDir(), base, false); err == nil {
		t.Fatal("publication par-dessus une autre clé acceptée")
	}
	if _, err := prepare(other, version(t, "1.3.0", other, true), t.TempDir(), base, true); err != nil {
		t.Fatalf("première publication forcée : %v", err)
	}

	// Site en panne : refus, sauf première publication voulue.
	broken := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "panne", 500) }))
	defer broken.Close()
	client = broken.Client()
	if _, err := prepare(k, version(t, "1.4.0", k, true), t.TempDir(), broken.URL+"/", false); err == nil {
		t.Fatal("publication sans lire la version en ligne")
	}
	if _, err := prepare(k, version(t, "1.4.0", k, true), t.TempDir(), broken.URL+"/", true); err != nil {
		t.Fatalf("première publication sur site en panne : %v", err)
	}
}

// Un lien à la place d'un fichier (notes.txt vers l'environnement, par exemple) est refusé.
func TestPreparerRefuseLesLiens(t *testing.T) {
	k := key(t, 1)
	live := ""
	base := serve(t, &live)
	for _, name := range []string{"notes.txt", "version.txt", "QG.exe"} {
		dir := version(t, "1.1.0", k, true)
		target := filepath.Join(t.TempDir(), "ailleurs")
		data, _ := os.ReadFile(filepath.Join(dir, name))
		_ = os.WriteFile(target, data, 0o644)
		_ = os.Remove(filepath.Join(dir, name))
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skip("liens symboliques indisponibles :", err)
		}
		if _, err := prepare(k, dir, t.TempDir(), base, true); err == nil {
			t.Fatalf("%s en lien symbolique accepté", name)
		}
	}
}

func TestCut(t *testing.T) {
	if got := cut("été", 2); got != "é" {
		t.Errorf("cut = %q", got)
	}
	if got := cut("abc", 10); got != "abc" {
		t.Errorf("cut = %q", got)
	}
}
