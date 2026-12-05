// Outil de publication des mises à jour de QG, lancé par GitHub Actions.
//
// La graine de signature (32 octets en base64) vient de la variable QG_CLE_SIGNATURE, c'est-à-dire
// du secret du dépôt. Elle n'est jamais écrite sur le disque ni affichée.
//
//	outil cle-publique
//	    affiche la clé publique à compiler dans QG.
//	outil preparer <dossier-version> <dossier-site> <https://…/>
//	    contrôle le QG.exe de <dossier-version> (taille, clé publique compilée, version plus récente
//	    que celle en ligne), signe le manifeste et prépare le site : stable.json, QG.exe,
//	    QG-x.y.z.exe, la version précédente et une page de téléchargement. Affiche la version.
//	    Seulement avec QG_PREMIERE=1 : publie même si la version en ligne est absente ou illisible
//	    (site neuf, ou nouvelle clé après la perte de l'ancienne).
//	outil verifier <https://…/stable.json> <x.y.z>
//	    relit la version en ligne : signature, numéro, puis taille et empreinte de l'exe annoncé.
//	    La clé publique vient de QG_CLE_PUBLIQUE.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"qgmaj/maj"
)

var (
	client  = &http.Client{Timeout: 5 * time.Minute}
	retries = 12 // vérification en ligne : la mise en ligne peut prendre une minute
	pause   = 10 * time.Second
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "outil :", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("commande attendue : cle-publique, preparer ou verifier")
	}
	switch args[0] {
	case "cle-publique":
		k, err := privateKey()
		if err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)))
		return nil
	case "preparer":
		if len(args) != 4 {
			return errors.New("usage : preparer <dossier-version> <dossier-site> <https://…/>")
		}
		k, err := privateKey()
		if err != nil {
			return err
		}
		v, err := prepare(k, args[1], args[2], args[3], os.Getenv("QG_PREMIERE") == "1")
		if err != nil {
			return err
		}
		fmt.Println(v)
		return nil
	case "verifier":
		if len(args) != 3 || !strings.HasPrefix(args[1], "https://") {
			return errors.New("usage : verifier <https://…/stable.json> <x.y.z>")
		}
		pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("QG_CLE_PUBLIQUE")))
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("QG_CLE_PUBLIQUE absente ou invalide")
		}
		return verifyOnline(ed25519.PublicKey(pub), args[1], args[2])
	}
	return fmt.Errorf("commande inconnue : %s", args[0])
}

func privateKey() (ed25519.PrivateKey, error) {
	s := os.Getenv("QG_CLE_SIGNATURE")
	if s == "" {
		return nil, errors.New("secret QG_CLE_SIGNATURE absent")
	}
	return maj.KeyFromSeed(s)
}

func prepare(k ed25519.PrivateKey, dir, site, base string, first bool) (string, error) {
	if !strings.HasPrefix(base, "https://") || !strings.HasSuffix(base, "/") {
		return "", errors.New("adresse publique attendue sous la forme https://…/")
	}
	pub := k.Public().(ed25519.PublicKey)
	// Fichiers ordinaires seulement : un lien (vers /proc/self/environ, par exemple) ferait lire
	// autre chose, jusqu'à la graine elle-même, et le publierait dans le manifeste.
	for _, name := range []string{"QG.exe", "version.txt", "notes.txt"} {
		fi, err := os.Lstat(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) && name == "notes.txt" {
			continue
		}
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("%s n'est pas un fichier ordinaire : refusé", name)
		}
	}
	vb, err := os.ReadFile(filepath.Join(dir, "version.txt"))
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(vb))
	if maj.ParseVersion(version) == nil {
		return "", fmt.Errorf("version illisible : %q", version)
	}
	notes := ""
	if nb, err := os.ReadFile(filepath.Join(dir, "notes.txt")); err == nil {
		notes = cut(strings.TrimSpace(string(nb)), 2000)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	exe, err := os.ReadFile(filepath.Join(dir, "QG.exe"))
	if err != nil {
		return "", err
	}
	if len(exe) < 1<<20 || len(exe) > maj.MaxExe {
		return "", fmt.Errorf("taille de QG.exe inattendue : %d octets", len(exe))
	}
	// Un exe sans la bonne clé ne pourrait plus jamais accepter de mise à jour.
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if !bytes.Contains(exe, []byte(pubB64)) {
		return "", fmt.Errorf("QG.exe ne contient pas la clé publique de ce dépôt (%s)", pubB64)
	}
	prev, prevExe, err := published(base, pub, first)
	if err != nil {
		return "", err
	}
	if prev != nil && maj.Compare(version, prev.Version) <= 0 {
		return "", fmt.Errorf("QG %s n'est pas plus récent que la version en ligne (%s)", version, prev.Version)
	}
	sum := sha256.Sum256(exe)
	m := maj.Manifest{
		App: "QG", Version: version, File: "QG-" + version + ".exe", SHA256: hex.EncodeToString(sum[:]),
		Size: int64(len(exe)), Date: time.Now().UTC().Format(time.RFC3339), Notes: notes,
	}
	raw, err := maj.Sign(k, m)
	if err != nil {
		return "", err
	}
	if _, err := maj.Verify(raw, pub); err != nil { // relecture avant publication
		return "", err
	}
	files := map[string][]byte{m.File: exe, "QG.exe": exe, "stable.json": raw, "index.html": page(m)}
	if prev != nil {
		files[prev.File] = prevExe // pour revenir en arrière
	}
	if err := os.MkdirAll(site, 0o755); err != nil {
		return "", err
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(site, name), data, 0o644); err != nil {
			return "", err
		}
	}
	return version, nil
}

// published : la version en ligne (nil s'il n'y en a pas encore) et son exe, vérifiés.
func published(base string, pub ed25519.PublicKey, first bool) (*maj.Manifest, []byte, error) {
	raw, status, err := get(base+"stable.json", 64<<10)
	if err != nil || status != 200 {
		if first {
			return nil, nil, nil // premier site
		}
		if err == nil {
			err = fmt.Errorf("réponse %d", status)
		}
		return nil, nil, fmt.Errorf("version en ligne illisible (%v) ; pour un site neuf, ajouter premiere=1 à publication.txt", err)
	}
	m, err := maj.Verify(raw, pub)
	if err != nil {
		if first {
			fmt.Fprintln(os.Stderr, "attention : la version en ligne n'est pas signée par cette clé, elle est remplacée")
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("la version en ligne n'est pas signée par la clé de ce dépôt : %v", err)
	}
	exe, status, err := get(base+m.File, maj.MaxExe)
	if err != nil || status != 200 {
		return nil, nil, fmt.Errorf("%s en ligne introuvable (%d, %v)", m.File, status, err)
	}
	sum := sha256.Sum256(exe)
	if int64(len(exe)) != m.Size || hex.EncodeToString(sum[:]) != m.SHA256 {
		return nil, nil, fmt.Errorf("%s en ligne ne correspond pas à son manifeste", m.File)
	}
	return &m, exe, nil
}

func verifyOnline(pub ed25519.PublicKey, manifestURL, version string) error {
	base := manifestURL[:strings.LastIndex(manifestURL, "/")+1]
	var last error
	for i := 0; i < retries; i++ {
		if i > 0 {
			time.Sleep(pause)
		}
		raw, status, err := get(manifestURL, 64<<10)
		if err != nil || status != 200 {
			last = fmt.Errorf("stable.json : réponse %d, %v", status, err)
			continue
		}
		m, err := maj.Verify(raw, pub)
		if err != nil {
			last = err
			continue
		}
		if m.Version != version {
			last = fmt.Errorf("version en ligne %s, attendu %s", m.Version, version)
			continue
		}
		exe, status, err := get(base+m.File, maj.MaxExe)
		if err != nil || status != 200 {
			last = fmt.Errorf("%s : réponse %d, %v", m.File, status, err)
			continue
		}
		sum := sha256.Sum256(exe)
		if int64(len(exe)) != m.Size || hex.EncodeToString(sum[:]) != m.SHA256 {
			return fmt.Errorf("%s en ligne ne correspond pas au manifeste", m.File)
		}
		fmt.Printf("en ligne : QG %s, %d octets, signature et empreinte valides\n", m.Version, m.Size)
		return nil
	}
	return last
}

// get lit une adresse sans cache intermédiaire (paramètre ajouté, ignoré par le site).
func get(u string, max int64) ([]byte, int, error) {
	req, err := http.NewRequest("GET", u+"?v="+strconv.FormatInt(time.Now().UnixNano(), 10), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, resp.StatusCode, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, 200, err
	}
	if int64(len(b)) > max {
		return nil, 200, errors.New("réponse trop grande")
	}
	return b, 200, nil
}

// cut tronque à n octets sans couper un caractère.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.TrimSpace(s[:n])
}

func page(m maj.Manifest) []byte {
	d := m.Date
	if t, err := time.Parse(time.RFC3339, m.Date); err == nil {
		d = t.Format("02/01/2006")
	}
	return []byte(`<!doctype html>
<html lang="fr">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>QG</title>
<style>body{font:17px/1.55 system-ui,sans-serif;max-width:34rem;margin:5rem auto;padding:0 1.2rem;color:#15171c}a{color:inherit}</style>
<h1>QG</h1>
<p>Version ` + html.EscapeString(m.Version) + `, publiée le ` + html.EscapeString(d) + `.</p>
<p><a href="QG.exe">Télécharger QG pour Windows</a></p>
<p>Une fois installé, QG se met à jour tout seul.</p>
</html>
`)
}
