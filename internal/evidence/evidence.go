// Package evidence signs and verifies in-toto statements for local scan reports.
package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	payloadType   = "application/vnd.in-toto+json"
	statementType = "https://in-toto.io/Statement/v1"
	predicateType = "urn:sentra:scan-report:v1"
)

type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

type signature struct {
	KeyID string `json:"keyid"`
	Value []byte `json:"sig"`
}

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string    `json:"_type"`
	PredicateType string    `json:"predicateType"`
	Subject       []subject `json:"subject"`
	Predicate     struct {
		SignedAt time.Time `json:"signedAt"`
	} `json:"predicate"`
}

func Sign(w io.Writer, reportPath, keyPath string, signedAt time.Time) error {
	key, err := ReadReportPrivateKey(keyPath)
	if err != nil {
		return err
	}
	defer clear(key)
	digest, err := reportDigest(reportPath)
	if err != nil {
		return err
	}
	return signDigest(w, filepath.Base(reportPath), digest, key, signedAt)
}

func ReadReportPrivateKey(keyPath string) (ed25519.PrivateKey, error) {
	encodedKey, err := readPEM(keyPath, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(encodedKey)
	clear(encodedKey)
	if err != nil {
		return nil, errors.New("invalid PKCS#8 private key")
	}
	key, ok := parsedKey.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("expected an Ed25519 private key")
	}
	return key, nil
}

func SignBytes(w io.Writer, name string, data []byte, key ed25519.PrivateKey, signedAt time.Time) error {
	return signDigest(w, name, fmt.Sprintf("%x", sha256.Sum256(data)), key, signedAt)
}

func signDigest(w io.Writer, name, digest string, key ed25519.PrivateKey, signedAt time.Time) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("invalid Ed25519 signing key")
	}
	body := statement{
		Type: statementType, PredicateType: predicateType,
		Subject: []subject{{Name: name, Digest: map[string]string{"sha256": digest}}},
	}
	body.Predicate.SignedAt = signedAt.UTC()
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	public := key.Public().(ed25519.PublicKey)
	keyID := fmt.Sprintf("%x", sha256.Sum256(public))
	return json.NewEncoder(w).Encode(envelope{
		PayloadType: payloadType, Payload: payload,
		Signatures: []signature{{KeyID: keyID, Value: ed25519.Sign(key, pae(payload))}},
	})
}

func Verify(reportPath, keyPath, envelopePath string) error {
	digest, err := reportDigest(reportPath)
	if err != nil {
		return err
	}
	return verifyDigest(digest, keyPath, envelopePath)
}

func VerifyBytes(data []byte, keyPath, envelopePath string) error {
	digest := sha256.Sum256(data)
	return verifyDigest(fmt.Sprintf("%x", digest), keyPath, envelopePath)
}

func ReadReportPublicKey(keyPath string) (ed25519.PublicKey, error) {
	encodedKey, err := readPEM(keyPath, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	parsedKey, err := x509.ParsePKIXPublicKey(encodedKey)
	if err != nil {
		return nil, errors.New("invalid PKIX public key")
	}
	key, ok := parsedKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("expected an Ed25519 public key")
	}
	return key, nil
}

func verifyDigest(digest, keyPath, envelopePath string) error {
	key, err := ReadReportPublicKey(keyPath)
	if err != nil {
		return err
	}
	encoded, err := readBounded(envelopePath, 64<<10)
	if err != nil {
		return err
	}
	return VerifyReportEnvelope(digest, encoded, key)
}

func VerifyReportEnvelope(digest string, encoded []byte, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 report key")
	}
	var signed envelope
	if ValidateUniqueJSON(encoded) != nil || json.Unmarshal(encoded, &signed) != nil || signed.PayloadType != payloadType || len(signed.Signatures) != 1 {
		return errors.New("invalid Sentra DSSE envelope")
	}
	if !ed25519.Verify(key, pae(signed.Payload), signed.Signatures[0].Value) {
		return errors.New("attestation signature verification failed")
	}
	var body statement
	if ValidateUniqueJSON(signed.Payload) != nil || json.Unmarshal(signed.Payload, &body) != nil || body.Type != statementType ||
		body.PredicateType != predicateType || len(body.Subject) != 1 || body.Predicate.SignedAt.IsZero() {
		return errors.New("invalid Sentra in-toto statement")
	}
	if digest != body.Subject[0].Digest["sha256"] {
		return errors.New("report digest does not match the attestation")
	}
	return nil
}

func pae(payload []byte) []byte {
	prefix := fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append(prefix, payload...)
}

func readPEM(path, blockType string) ([]byte, error) {
	data, err := readBounded(path, 16<<10)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	block, remainder := pem.Decode(data)
	if block == nil || block.Type != blockType || len(bytes.TrimSpace(remainder)) != 0 {
		return nil, fmt.Errorf("expected one %s PEM block", blockType)
	}
	return block.Bytes, nil
}

func readBounded(filename string, max int64) ([]byte, error) {
	file, err := openInput(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if int64(len(data)) > max {
		return nil, errors.New("evidence file exceeds the size limit")
	}
	return data, err
}

func reportDigest(path string) (string, error) {
	file, err := openInput(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func openInput(path string) (*os.File, error) {
	before, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("evidence input must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		file.Close()
		return nil, errors.New("evidence file changed during open")
	}
	return file, nil
}
