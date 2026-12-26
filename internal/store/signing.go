package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// AlgoHybrid combines classical Ed25519 with post-quantum NIST FIPS 204 ML-DSA-65.
	// Both halves must verify, protecting against either classical or quantum forgery.
	AlgoHybrid = "ed25519+ml-dsa-65"
	// AlgoMLDSA65 uses standalone NIST FIPS 204 ML-DSA-65.
	AlgoMLDSA65 = "ml-dsa-65"
	// AlgoEd25519 uses standalone classical Ed25519.
	AlgoEd25519 = "ed25519"

	realisationSigContext = "bomtree-realisation-v1"
)

// Signer signs realisation payloads using an algorithm-agile key (default: hybrid ed25519+ml-dsa-65).
type Signer struct {
	algo  string
	ed    ed25519.PrivateKey
	mldsa *mldsa65.PrivateKey
}

// Verifier verifies realisation signatures using an algorithm-agile public key.
type Verifier struct {
	algo  string
	ed    ed25519.PublicKey
	mldsa *mldsa65.PublicKey
}

// GenerateHybridKeyPair generates a post-quantum hybrid ed25519+ml-dsa-65 key pair.
// If r is nil, crypto/rand.Reader is used.
func GenerateHybridKeyPair(r io.Reader) (*Verifier, *Signer, error) {
	if r == nil {
		r = rand.Reader
	}
	edPub, edPriv, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, nil, fmt.Errorf("generating ed25519 key: %w", err)
	}
	mlPub, mlPriv, err := mldsa65.GenerateKey(r)
	if err != nil {
		return nil, nil, fmt.Errorf("generating ml-dsa-65 key: %w", err)
	}
	return &Verifier{algo: AlgoHybrid, ed: edPub, mldsa: mlPub},
		&Signer{algo: AlgoHybrid, ed: edPriv, mldsa: mlPriv}, nil
}

// GenerateMLDSA65KeyPair generates a standalone ML-DSA-65 (FIPS 204) key pair.
// If r is nil, crypto/rand.Reader is used.
func GenerateMLDSA65KeyPair(r io.Reader) (*Verifier, *Signer, error) {
	if r == nil {
		r = rand.Reader
	}
	mlPub, mlPriv, err := mldsa65.GenerateKey(r)
	if err != nil {
		return nil, nil, fmt.Errorf("generating ml-dsa-65 key: %w", err)
	}
	return &Verifier{algo: AlgoMLDSA65, mldsa: mlPub},
		&Signer{algo: AlgoMLDSA65, mldsa: mlPriv}, nil
}

// GenerateEd25519KeyPair generates a standalone Ed25519 key pair.
// If r is nil, crypto/rand.Reader is used.
func GenerateEd25519KeyPair(r io.Reader) (*Verifier, *Signer, error) {
	if r == nil {
		r = rand.Reader
	}
	edPub, edPriv, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, nil, fmt.Errorf("generating ed25519 key: %w", err)
	}
	return &Verifier{algo: AlgoEd25519, ed: edPub},
		&Signer{algo: AlgoEd25519, ed: edPriv}, nil
}

// Algorithm returns the signer's algorithm identifier.
func (s *Signer) Algorithm() string {
	if s == nil {
		return ""
	}
	return s.algo
}

// Algorithm returns the verifier's algorithm identifier.
func (v *Verifier) Algorithm() string {
	if v == nil {
		return ""
	}
	return v.algo
}

// String encodes the public key with its explicit algorithm prefix:
//   - ed25519:<b64>
//   - ml-dsa-65:<b64>
//   - ed25519+ml-dsa-65:<b64-ed25519>+<b64-mldsa65>
func (v *Verifier) String() string {
	if v == nil {
		return ""
	}
	switch v.algo {
	case AlgoEd25519:
		return AlgoEd25519 + ":" + base64.RawURLEncoding.EncodeToString(v.ed)
	case AlgoMLDSA65:
		return AlgoMLDSA65 + ":" + base64.RawURLEncoding.EncodeToString(v.mldsa.Bytes())
	case AlgoHybrid:
		return AlgoHybrid + ":" +
			base64.RawURLEncoding.EncodeToString(v.ed) + "+" +
			base64.RawURLEncoding.EncodeToString(v.mldsa.Bytes())
	default:
		return ""
	}
}

// ParsePublicKey parses an algorithm-prefixed public key string.
func ParsePublicKey(encoded string) (*Verifier, error) {
	algo, body, ok := strings.Cut(strings.TrimSpace(encoded), ":")
	if !ok || body == "" {
		return nil, fmt.Errorf("invalid public key %q: expected <algo>:<data>", encoded)
	}
	switch algo {
	case AlgoEd25519:
		raw, err := base64.RawURLEncoding.DecodeString(body)
		if err != nil {
			return nil, fmt.Errorf("decoding ed25519 public key: %w", err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid ed25519 public key length %d (want %d)", len(raw), ed25519.PublicKeySize)
		}
		return &Verifier{algo: AlgoEd25519, ed: ed25519.PublicKey(raw)}, nil

	case AlgoMLDSA65:
		mlPub, err := unmarshalMLDSA65Pub(body)
		if err != nil {
			return nil, err
		}
		return &Verifier{algo: AlgoMLDSA65, mldsa: mlPub}, nil

	case AlgoHybrid:
		edB64, mlB64, ok := strings.Cut(body, "+")
		if !ok || edB64 == "" || mlB64 == "" || strings.Contains(mlB64, "+") {
			return nil, fmt.Errorf("invalid hybrid public key: expected ed25519+ml-dsa-65:<ed_b64>+<mldsa_b64>")
		}
		edRaw, err := base64.RawURLEncoding.DecodeString(edB64)
		if err != nil {
			return nil, fmt.Errorf("decoding hybrid ed25519 public key: %w", err)
		}
		if len(edRaw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid hybrid ed25519 public key length %d (want %d)", len(edRaw), ed25519.PublicKeySize)
		}
		mlPub, err := unmarshalMLDSA65Pub(mlB64)
		if err != nil {
			return nil, fmt.Errorf("hybrid key: %w", err)
		}
		return &Verifier{algo: AlgoHybrid, ed: ed25519.PublicKey(edRaw), mldsa: mlPub}, nil

	default:
		return nil, fmt.Errorf("unsupported public key algorithm %q", algo)
	}
}

// ParsePublicKeys parses a map of keyID -> algorithm-prefixed public key string.
func ParsePublicKeys(raw map[string]string) (map[string]*Verifier, error) {
	out := make(map[string]*Verifier, len(raw))
	for id, encoded := range raw {
		v, err := ParsePublicKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", id, err)
		}
		out[id] = v
	}
	return out, nil
}

// Sign produces an algorithm-prefixed signature string over payload.
func (s *Signer) Sign(payload []byte) (string, error) {
	if s == nil {
		return "", fmt.Errorf("nil signer")
	}
	switch s.algo {
	case AlgoEd25519:
		if len(s.ed) != ed25519.PrivateKeySize {
			return "", fmt.Errorf("invalid ed25519 private key length %d", len(s.ed))
		}
		return AlgoEd25519 + ":" + base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.ed, payload)), nil

	case AlgoMLDSA65:
		if s.mldsa == nil {
			return "", fmt.Errorf("nil ml-dsa-65 private key")
		}
		sig, err := signMLDSA65(s.mldsa, payload)
		if err != nil {
			return "", err
		}
		return AlgoMLDSA65 + ":" + base64.RawURLEncoding.EncodeToString(sig), nil

	case AlgoHybrid:
		if len(s.ed) != ed25519.PrivateKeySize || s.mldsa == nil {
			return "", fmt.Errorf("incomplete hybrid signing key")
		}
		edSig := ed25519.Sign(s.ed, payload)
		mlSig, err := signMLDSA65(s.mldsa, payload)
		if err != nil {
			return "", err
		}
		return AlgoHybrid + ":" +
			base64.RawURLEncoding.EncodeToString(edSig) + "+" +
			base64.RawURLEncoding.EncodeToString(mlSig), nil

	default:
		return "", fmt.Errorf("unsupported signing algorithm %q", s.algo)
	}
}

// Verify checks encodedSig against payload and strictly enforces exact algorithm match
// (preventing downgrade attacks such as supplying an ed25519 signature for a hybrid key).
func (v *Verifier) Verify(payload []byte, encodedSig string) bool {
	if v == nil {
		return false
	}
	algo, body, ok := strings.Cut(strings.TrimSpace(encodedSig), ":")
	if !ok || body == "" || algo != v.algo {
		return false
	}
	switch v.algo {
	case AlgoEd25519:
		if len(v.ed) != ed25519.PublicKeySize {
			return false
		}
		sigBytes, err := base64.RawURLEncoding.DecodeString(body)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(v.ed, payload, sigBytes)

	case AlgoMLDSA65:
		if v.mldsa == nil {
			return false
		}
		sigBytes, err := base64.RawURLEncoding.DecodeString(body)
		if err != nil || len(sigBytes) != mldsa65.SignatureSize {
			return false
		}
		return mldsa65.Verify(v.mldsa, payload, []byte(realisationSigContext), sigBytes)

	case AlgoHybrid:
		if len(v.ed) != ed25519.PublicKeySize || v.mldsa == nil {
			return false
		}
		edB64, mlB64, ok := strings.Cut(body, "+")
		if !ok || edB64 == "" || mlB64 == "" || strings.Contains(mlB64, "+") {
			return false
		}
		edSig, err := base64.RawURLEncoding.DecodeString(edB64)
		if err != nil || len(edSig) != ed25519.SignatureSize {
			return false
		}
		mlSig, err := base64.RawURLEncoding.DecodeString(mlB64)
		if err != nil || len(mlSig) != mldsa65.SignatureSize {
			return false
		}
		// BOTH classical and post-quantum halves must verify.
		edOK := ed25519.Verify(v.ed, payload, edSig)
		mlOK := mldsa65.Verify(v.mldsa, payload, []byte(realisationSigContext), mlSig)
		return edOK && mlOK

	default:
		return false
	}
}

// SignRealisation appends an algorithm-agile signature over r's canonical payload.
func SignRealisation(r *Realisation, builderID, keyID string, signer *Signer) error {
	if signer == nil {
		return fmt.Errorf("nil signer")
	}
	payload, err := CanonicalRealisationPayload(r)
	if err != nil {
		return err
	}
	sig, err := signer.Sign(payload)
	if err != nil {
		return err
	}
	r.Signatures = append(r.Signatures, Signature{
		BuilderID: builderID,
		KeyID:     keyID,
		Algorithm: signer.Algorithm(),
		Sig:       sig,
	})
	return nil
}

var (
	// ErrBrokenSignature indicates a signature claiming a known trusted key ID
	// failed cryptographic verification or used a mismatched/downgraded algorithm.
	ErrBrokenSignature = errors.New("broken signature")

	// ErrUntrustedSigner indicates no known-key signature was broken, but the
	// realisation does not have enough valid signatures from trusted keys
	// (e.g. unknown key ID, unsigned, or insufficient quorum).
	ErrUntrustedSigner = errors.New("untrusted signer")
)

// VerifyRealisation verifies that r has at least quorum valid signatures from distinct trusted keys.
// A broken signature or algorithm mismatch from a known key returns ErrBrokenSignature.
// Unknown signers or insufficient quorum (with no broken known-key signatures) return ErrUntrustedSigner.
func VerifyRealisation(r *Realisation, pubKeys map[string]*Verifier, quorum int) error {
	if quorum <= 0 {
		quorum = 1
	}
	payload, err := CanonicalRealisationPayload(r)
	if err != nil {
		return err
	}
	verified := make(map[string]bool)
	for _, s := range r.Signatures {
		verifier, ok := pubKeys[s.KeyID]
		if !ok || verifier == nil {
			continue
		}
		if s.Algorithm != "" && s.Algorithm != verifier.Algorithm() {
			return fmt.Errorf("%w: realisation %s key %q algorithm mismatch (got %q, want %q)",
				ErrBrokenSignature, r.InputHash, s.KeyID, s.Algorithm, verifier.Algorithm())
		}
		if !verifier.Verify(payload, s.Sig) {
			return fmt.Errorf("%w: realisation %s key %q failed verification",
				ErrBrokenSignature, r.InputHash, s.KeyID)
		}
		verified[s.KeyID] = true
	}
	if len(verified) < quorum {
		return fmt.Errorf("%w: realisation %s has %d valid signature(s), requires quorum of %d",
			ErrUntrustedSigner, r.InputHash, len(verified), quorum)
	}
	return nil
}

func signMLDSA65(priv *mldsa65.PrivateKey, payload []byte) ([]byte, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(priv, payload, []byte(realisationSigContext), false, sig); err != nil {
		return nil, fmt.Errorf("ml-dsa-65 signing failed: %w", err)
	}
	return sig, nil
}

func unmarshalMLDSA65Pub(b64 string) (*mldsa65.PublicKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decoding ml-dsa-65 public key: %w", err)
	}
	if len(raw) != mldsa65.PublicKeySize {
		return nil, fmt.Errorf("invalid ml-dsa-65 public key length %d (want %d)", len(raw), mldsa65.PublicKeySize)
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("unmarshaling ml-dsa-65 public key: %w", err)
	}
	return &pk, nil
}

func unmarshalMLDSA65Priv(b64 string) (*mldsa65.PrivateKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decoding ml-dsa-65 private key: %w", err)
	}
	if len(raw) != mldsa65.PrivateKeySize {
		return nil, fmt.Errorf("invalid ml-dsa-65 private key length %d (want %d)", len(raw), mldsa65.PrivateKeySize)
	}
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("unmarshaling ml-dsa-65 private key: %w", err)
	}
	return &sk, nil
}

// String encodes the private key with its explicit private-key algorithm prefix using base64.RawURLEncoding:
//   - ed25519-priv:<b64url>
//   - ml-dsa-65-priv:<b64url>
//   - ed25519+ml-dsa-65-priv:<b64url-ed>+<b64url-mldsa>
func (s *Signer) String() string {
	if s == nil {
		return ""
	}
	switch s.algo {
	case AlgoEd25519:
		return AlgoEd25519 + "-priv:" + base64.RawURLEncoding.EncodeToString(s.ed)
	case AlgoMLDSA65:
		return AlgoMLDSA65 + "-priv:" + base64.RawURLEncoding.EncodeToString(s.mldsa.Bytes())
	case AlgoHybrid:
		return AlgoHybrid + "-priv:" +
			base64.RawURLEncoding.EncodeToString(s.ed) + "+" +
			base64.RawURLEncoding.EncodeToString(s.mldsa.Bytes())
	default:
		return ""
	}
}

// ParsePrivateKey parses an algorithm-prefixed private key string.
func ParsePrivateKey(encoded string) (*Signer, error) {
	prefix, body, ok := strings.Cut(strings.TrimSpace(encoded), ":")
	if !ok || body == "" {
		return nil, fmt.Errorf("invalid private key: expected <algo>-priv:<data>")
	}
	switch prefix {
	case AlgoEd25519 + "-priv":
		raw, err := base64.RawURLEncoding.DecodeString(body)
		if err != nil {
			return nil, fmt.Errorf("decoding ed25519 private key: %w", err)
		}
		if len(raw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid ed25519 private key length %d (want %d)", len(raw), ed25519.PrivateKeySize)
		}
		return &Signer{algo: AlgoEd25519, ed: ed25519.PrivateKey(raw)}, nil

	case AlgoMLDSA65 + "-priv":
		mlPriv, err := unmarshalMLDSA65Priv(body)
		if err != nil {
			return nil, err
		}
		return &Signer{algo: AlgoMLDSA65, mldsa: mlPriv}, nil

	case AlgoHybrid + "-priv":
		edB64, mlB64, ok := strings.Cut(body, "+")
		if !ok || edB64 == "" || mlB64 == "" || strings.Contains(mlB64, "+") {
			return nil, fmt.Errorf("invalid hybrid private key: expected ed25519+ml-dsa-65-priv:<ed_b64>+<mldsa_b64>")
		}
		edRaw, err := base64.RawURLEncoding.DecodeString(edB64)
		if err != nil {
			return nil, fmt.Errorf("decoding hybrid ed25519 private key: %w", err)
		}
		if len(edRaw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid hybrid ed25519 private key length %d (want %d)", len(edRaw), ed25519.PrivateKeySize)
		}
		mlPriv, err := unmarshalMLDSA65Priv(mlB64)
		if err != nil {
			return nil, fmt.Errorf("hybrid private key: %w", err)
		}
		return &Signer{algo: AlgoHybrid, ed: ed25519.PrivateKey(edRaw), mldsa: mlPriv}, nil

	default:
		return nil, fmt.Errorf("unsupported private key algorithm prefix %q", prefix)
	}
}

// WriteKeyPair writes the private key (0600) and public key (0644) to disk.
func WriteKeyPair(privPath, pubPath string, pub *Verifier, priv *Signer) error {
	if pub == nil || priv == nil {
		return fmt.Errorf("key pair must not be nil")
	}
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(privPath, []byte(priv.String()+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(pubPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(pubPath, []byte(pub.String()+"\n"), 0o644)
}

// LoadPrivateKeyFile reads and parses a private key file produced by WriteKeyPair.
func LoadPrivateKeyFile(path string) (*Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(string(data))
}

