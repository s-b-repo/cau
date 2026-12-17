// Package pqicmp provides a post-quantum encrypted, multi-channel ICMP alert
// transport and management dashboard API with QUIC-style 4-packet Forward
// Error Correction (3 data + 1 XOR parity shard: any 1 of 4 packets may be
// lost or corrupted and the message is recovered losslessly).
//
// Cryptography uses Go's standard library exclusively:
//   - Key encapsulation: hybrid NIST FIPS 203 ML-KEM-1024 + X25519 ECDH
//   - Key derivation:    HKDF-SHA256 with domain separation
//   - AEAD encryption:   AES-256-GCM over header + AAD
//   - Optional auth:     Ed25519 sender signature
package pqicmp

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
)

const (
	// CipherSuite names the hybrid post-quantum construction.
	CipherSuite = "ML-KEM-1024+X25519+HKDF-SHA256+AES-256-GCM"

	envelopeMagic   = "PQIC"
	envelopeVersion = 1

	flagCompressed = 1 << 0
	flagSigned     = 1 << 1

	x25519KeyLen      = 32
	mlkem1024CTLen    = mlkem.CiphertextSize1024 // 1568 bytes
	maxEnvelopeBytes  = 4 << 20                  // 4 MiB bound on decrypted payload
	keyDomainInfo     = "cau-pqicmp-v1-mlkem1024-x25519-aes256gcm"
	publicKeyHeader   = "cau-pqicmp-v1 public-key"
	privateKeyHeader  = "cau-pqicmp-v1 private-key"
	ed25519PubHeader  = "ed25519-pub: "
	ed25519PrivHeader = "ed25519-seed: "
)

var (
	ErrBadEnvelope   = errors.New("pqicmp: malformed encrypted envelope")
	ErrDecryptFailed = errors.New("pqicmp: post-quantum authentication or decryption failed")
	ErrBadSignature  = errors.New("pqicmp: sender Ed25519 signature invalid or missing")
	ErrBadKey        = errors.New("pqicmp: invalid hybrid post-quantum key")
)

// PublicKey is the recipient's hybrid post-quantum public key
// (ML-KEM-1024 encapsulation key + X25519 public key).
type PublicKey struct {
	MLKEM  *mlkem.EncapsulationKey1024
	X25519 *ecdh.PublicKey
}

// PrivateKey is the recipient's hybrid post-quantum private key
// (ML-KEM-1024 decapsulation key + X25519 private key).
type PrivateKey struct {
	MLKEM  *mlkem.DecapsulationKey1024
	X25519 *ecdh.PrivateKey
}

// GenerateKeyPair creates a fresh hybrid ML-KEM-1024 + X25519 key pair.
func GenerateKeyPair() (*PrivateKey, *PublicKey, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, fmt.Errorf("pqicmp: generate ML-KEM-1024 key: %w", err)
	}
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pqicmp: generate X25519 key: %w", err)
	}
	priv := &PrivateKey{MLKEM: dk, X25519: xk}
	pub := &PublicKey{MLKEM: dk.EncapsulationKey(), X25519: xk.PublicKey()}
	return priv, pub, nil
}

// Public derives the public half of a PrivateKey.
func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{MLKEM: k.MLKEM.EncapsulationKey(), X25519: k.X25519.PublicKey()}
}

// MarshalText serializes a PublicKey into a compact, auditable text format.
func (p *PublicKey) MarshalText() []byte {
	var b strings.Builder
	b.WriteString(publicKeyHeader + "\n")
	b.WriteString("ml-kem-1024: " + base64.StdEncoding.EncodeToString(p.MLKEM.Bytes()) + "\n")
	b.WriteString("x25519: " + base64.StdEncoding.EncodeToString(p.X25519.Bytes()) + "\n")
	return []byte(b.String())
}

// ParsePublicKey parses a serialized PublicKey.
func ParsePublicKey(data []byte) (*PublicKey, error) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != publicKeyHeader {
		return nil, fmt.Errorf("%w: unexpected header", ErrBadKey)
	}
	var mlkemBytes, xBytes []byte
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ml-kem-1024:"); ok {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("%w: ml-kem-1024 base64: %v", ErrBadKey, err)
			}
			mlkemBytes = b
		} else if v, ok := strings.CutPrefix(line, "x25519:"); ok {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("%w: x25519 base64: %v", ErrBadKey, err)
			}
			xBytes = b
		}
	}
	ek, err := mlkem.NewEncapsulationKey1024(mlkemBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: ml-kem-1024: %v", ErrBadKey, err)
	}
	xk, err := ecdh.X25519().NewPublicKey(xBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519: %v", ErrBadKey, err)
	}
	return &PublicKey{MLKEM: ek, X25519: xk}, nil
}

// MarshalText serializes a PrivateKey (seed form) for mode-0600 storage.
func (k *PrivateKey) MarshalText() []byte {
	var b strings.Builder
	b.WriteString(privateKeyHeader + "\n")
	b.WriteString("ml-kem-1024-seed: " + base64.StdEncoding.EncodeToString(k.MLKEM.Bytes()) + "\n")
	b.WriteString("x25519-priv: " + base64.StdEncoding.EncodeToString(k.X25519.Bytes()) + "\n")
	return []byte(b.String())
}

// ParsePrivateKey parses a serialized PrivateKey.
func ParsePrivateKey(data []byte) (*PrivateKey, error) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != privateKeyHeader {
		return nil, fmt.Errorf("%w: unexpected header", ErrBadKey)
	}
	var mlkemSeed, xBytes []byte
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ml-kem-1024-seed:"); ok {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("%w: ml-kem-1024 seed: %v", ErrBadKey, err)
			}
			mlkemSeed = b
		} else if v, ok := strings.CutPrefix(line, "x25519-priv:"); ok {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("%w: x25519 priv: %v", ErrBadKey, err)
			}
			xBytes = b
		}
	}
	dk, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: ml-kem-1024: %v", ErrBadKey, err)
	}
	xk, err := ecdh.X25519().NewPrivateKey(xBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519: %v", ErrBadKey, err)
	}
	return &PrivateKey{MLKEM: dk, X25519: xk}, nil
}

// WriteKeyFile writes key material atomically with the given mode (0600 for
// private keys, 0644 for public): the temp file is fchmodded to perm and
// fsynced before the rename and the directory is fsynced after, so a
// pre-existing looser-mode file is replaced at exactly perm and a crash
// cannot leave a half-written key. A symlink at path is refused.
func WriteKeyFile(path string, data []byte, perm os.FileMode) error {
	return safefs.WriteFileAtomic(path, data, perm)
}

// LoadPublicKeyFile reads and parses a hybrid PQ public key from disk.
func LoadPublicKeyFile(path string) (*PublicKey, error) {
	data, err := safefs.ReadFile(path, 1<<20)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(data)
}

// LoadPrivateKeyFile reads and parses a hybrid PQ private key from disk.
func LoadPrivateKeyFile(path string) (*PrivateKey, error) {
	data, err := safefs.ReadFile(path, 1<<20)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(data)
}

// Seal encrypts plaintext to recipient pub using hybrid ML-KEM-1024 + X25519
// + HKDF-SHA256 + AES-256-GCM. If signer is non-nil, an Ed25519 signature over
// the sealed envelope is appended for sender authentication.
//
// Wire layout:
//
//	[0..4)    "PQIC" magic
//	[4]       version (1)
//	[5]       flags (bit0=gzip, bit1=ed25519-signed)
//	[6..8)    uint16 ML-KEM ciphertext length (1568)
//	[8..40)   ephemeral X25519 public key (32 bytes)
//	[40..40+ctLen) ML-KEM-1024 ciphertext (1568 bytes)
//	[..+12)   AES-256-GCM nonce (12 bytes)
//	[..+N)    AES-256-GCM ciphertext + 16B tag
//	[optional 64B] Ed25519 signature over SHA-256(everything before signature)
func Seal(pub *PublicKey, signer ed25519.PrivateKey, aad, plaintext []byte) ([]byte, error) {
	if pub == nil || pub.MLKEM == nil || pub.X25519 == nil {
		return nil, ErrBadKey
	}
	if len(plaintext) > maxEnvelopeBytes {
		return nil, fmt.Errorf("pqicmp: plaintext exceeds %d byte cap", maxEnvelopeBytes)
	}

	var flags byte
	body := plaintext
	if len(plaintext) >= 128 {
		var zbuf bytes.Buffer
		zw, err := gzip.NewWriterLevel(&zbuf, gzip.BestSpeed)
		if err == nil {
			if _, werr := zw.Write(plaintext); werr == nil && zw.Close() == nil && zbuf.Len() < len(plaintext) {
				body = zbuf.Bytes()
				flags |= flagCompressed
			}
		}
	}
	if len(signer) == ed25519.PrivateKeySize {
		flags |= flagSigned
	}

	// 1. Post-quantum ML-KEM-1024 encapsulation.
	mlkemSS, mlkemCT := pub.MLKEM.Encapsulate()

	// 2. Classical X25519 ephemeral ECDH.
	ephem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pqicmp: ephemeral X25519: %w", err)
	}
	xSS, err := ephem.ECDH(pub.X25519)
	if err != nil {
		return nil, fmt.Errorf("pqicmp: X25519 ECDH: %w", err)
	}
	ephemPub := ephem.PublicKey().Bytes()

	// 3. Derive hybrid AES-256 key via HKDF-SHA256 over (mlkemSS || xSS).
	ikm := make([]byte, 0, len(mlkemSS)+len(xSS))
	ikm = append(ikm, mlkemSS...)
	ikm = append(ikm, xSS...)
	salt := sha256.Sum256(append(append([]byte(nil), ephemPub...), mlkemCT...))
	aesKey, err := hkdf.Key(sha256.New, ikm, salt[:], keyDomainInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("pqicmp: HKDF: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	headerLen := 8 + x25519KeyLen + len(mlkemCT) + len(nonce)
	out := make([]byte, 0, headerLen+len(body)+gcm.Overhead()+ed25519.SignatureSize)
	out = append(out, envelopeMagic...)
	out = append(out, envelopeVersion, flags)
	var ctLenBuf [2]byte
	binary.BigEndian.PutUint16(ctLenBuf[:], uint16(len(mlkemCT)))
	out = append(out, ctLenBuf[:]...)
	out = append(out, ephemPub...)
	out = append(out, mlkemCT...)
	out = append(out, nonce...)

	fullAAD := make([]byte, 0, len(out)+len(aad))
	fullAAD = append(fullAAD, out...)
	fullAAD = append(fullAAD, aad...)
	ct := gcm.Seal(nil, nonce, body, fullAAD)
	out = append(out, ct...)

	if flags&flagSigned != 0 {
		digest := sha256.Sum256(out)
		sig := ed25519.Sign(signer, digest[:])
		out = append(out, sig...)
	}
	return out, nil
}

// Open decapsulates and decrypts an envelope produced by Seal. When verifyKey
// is non-nil, a valid Ed25519 sender signature is mandatory.
func Open(priv *PrivateKey, verifyKey ed25519.PublicKey, aad, sealed []byte) ([]byte, error) {
	if priv == nil || priv.MLKEM == nil || priv.X25519 == nil {
		return nil, ErrBadKey
	}
	minHeader := 8 + x25519KeyLen + mlkem1024CTLen + 12 + 16
	if len(sealed) < minHeader {
		return nil, ErrBadEnvelope
	}
	if string(sealed[:4]) != envelopeMagic || sealed[4] != envelopeVersion {
		return nil, ErrBadEnvelope
	}
	flags := sealed[5]
	ctLen := int(binary.BigEndian.Uint16(sealed[6:8]))
	if ctLen != mlkem1024CTLen {
		return nil, ErrBadEnvelope
	}

	payload := sealed
	if flags&flagSigned != 0 {
		if len(payload) < minHeader+ed25519.SignatureSize {
			return nil, ErrBadEnvelope
		}
		sig := payload[len(payload)-ed25519.SignatureSize:]
		payload = payload[:len(payload)-ed25519.SignatureSize]
		if len(verifyKey) == ed25519.PublicKeySize {
			digest := sha256.Sum256(payload)
			if !ed25519.Verify(verifyKey, digest[:], sig) {
				return nil, ErrBadSignature
			}
		}
	} else if len(verifyKey) == ed25519.PublicKeySize {
		return nil, ErrBadSignature
	}

	off := 8
	ephemPubBytes := payload[off : off+x25519KeyLen]
	off += x25519KeyLen
	mlkemCT := payload[off : off+ctLen]
	off += ctLen
	nonce := payload[off : off+12]
	off += 12
	headerEnd := off
	ciphertext := payload[off:]

	mlkemSS, err := priv.MLKEM.Decapsulate(mlkemCT)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	ephemPub, err := ecdh.X25519().NewPublicKey(ephemPubBytes)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	xSS, err := priv.X25519.ECDH(ephemPub)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	ikm := make([]byte, 0, len(mlkemSS)+len(xSS))
	ikm = append(ikm, mlkemSS...)
	ikm = append(ikm, xSS...)
	salt := sha256.Sum256(append(append([]byte(nil), ephemPubBytes...), mlkemCT...))
	aesKey, err := hkdf.Key(sha256.New, ikm, salt[:], keyDomainInfo, 32)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	fullAAD := make([]byte, 0, headerEnd+len(aad))
	fullAAD = append(fullAAD, payload[:headerEnd]...)
	fullAAD = append(fullAAD, aad...)
	plain, err := gcm.Open(nil, nonce, ciphertext, fullAAD)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	if flags&flagCompressed != 0 {
		zr, err := gzip.NewReader(bytes.NewReader(plain))
		if err != nil {
			return nil, ErrBadEnvelope
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, maxEnvelopeBytes+1))
		if err != nil || len(out) > maxEnvelopeBytes {
			return nil, ErrBadEnvelope
		}
		return out, nil
	}
	return plain, nil
}
