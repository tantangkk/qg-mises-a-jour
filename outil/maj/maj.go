// Package maj : format des manifestes de mise à jour de QG, partagé par l'application (qui
// vérifie) et l'outil de publication (qui signe).
package maj

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

const MaxExe = 200 << 20

var reFile = regexp.MustCompile(`^QG-\d{1,4}\.\d{1,4}\.\d{1,4}\.exe$`)

// Manifest décrit la dernière version publiée.
type Manifest struct {
	App     string `json:"app"`
	Version string `json:"version"`
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Date    string `json:"date"`
	Notes   string `json:"notes,omitempty"`
}

// Signed : le manifeste (JSON encodé en base64) et sa signature Ed25519, dans un seul fichier
// pour que la mise en ligne soit atomique.
type Signed struct {
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// FileOK : nom de fichier attendu pour une version.
func FileOK(name string) bool { return reFile.MatchString(name) }

// KeyFromSeed : clé privée depuis la graine (32 octets en base64) gardée en secret.
func KeyFromSeed(b64 string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("graine de signature invalide : 32 octets en base64 attendus")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Sign produit le fichier publié (stable.json).
func Sign(key ed25519.PrivateKey, m Manifest) ([]byte, error) {
	if err := m.check(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(Signed{
		Payload: base64.StdEncoding.EncodeToString(payload),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload)),
	}, "", "  ")
}

// Verify vérifie la signature puis la cohérence du manifeste.
func Verify(raw []byte, pub ed25519.PublicKey) (Manifest, error) {
	var m Manifest
	var s Signed
	if err := json.Unmarshal(raw, &s); err != nil {
		return m, errors.New("manifeste de mise à jour illisible")
	}
	payload, err1 := base64.StdEncoding.DecodeString(s.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(s.Sig)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return m, errors.New("manifeste de mise à jour mal formé")
	}
	if !ed25519.Verify(pub, payload, sig) {
		return m, errors.New("signature de la mise à jour invalide : ignorée")
	}
	if err := json.Unmarshal(payload, &m); err != nil {
		return m, errors.New("manifeste de mise à jour illisible")
	}
	if err := m.check(); err != nil {
		return m, err
	}
	m.SHA256 = strings.ToLower(m.SHA256)
	return m, nil
}

func (m Manifest) check() error {
	bad := errors.New("manifeste de mise à jour incohérent")
	if m.App != "QG" || ParseVersion(m.Version) == nil || !FileOK(m.File) || m.File != "QG-"+m.Version+".exe" ||
		m.Size < 1<<20 || m.Size > MaxExe || len(m.Notes) > 2000 {
		return bad
	}
	if b, err := hex.DecodeString(m.SHA256); err != nil || len(b) != sha256.Size {
		return bad
	}
	return nil
}

// ParseVersion lit « x.y.z » ; nil si le format est autre.
func ParseVersion(v string) []int {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		if len(p) == 0 || len(p) > 4 || (len(p) > 1 && p[0] == '0') || strings.Trim(p, "0123456789") != "" {
			return nil
		}
		out[i], _ = strconv.Atoi(p)
	}
	return out
}

// Compare : -1, 0 ou 1 ; une version illisible est plus ancienne que tout.
func Compare(a, b string) int {
	va, vb := ParseVersion(a), ParseVersion(b)
	switch {
	case va == nil && vb == nil:
		return 0
	case va == nil:
		return -1
	case vb == nil:
		return 1
	}
	for i := 0; i < 3; i++ {
		if va[i] != vb[i] {
			if va[i] < vb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}
