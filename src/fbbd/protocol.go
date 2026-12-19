// Package fbbd is the FBB onion-routing protocol (M2 prototype).
//
// Every cell on the wire is exactly CellSize bytes, regardless of the real
// traffic it carries. Circuits are established Tor-style: the client sends a
// CREATE cell with its ephemeral X25519 public key, each hop derives a
// symmetric circuit key via DH, and nodes peel one AES-GCM layer per hop.
// Cover traffic keeps the wire busy at a constant rate.
package fbbd

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
)

// CellSize is the fixed size of every cell on the wire, in bytes.
const CellSize = 512

// Cell types.
const (
	TypeData    byte = 1 // payload cell (AEAD-sealed)
	TypeCreate  byte = 2 // circuit bootstrap: client's ephemeral DH public key
	TypeKeyDist byte = 3 // next hop's client ephemeral DH public key
	TypeCover   byte = 4 // cover traffic: padding, no payload
)

// AddrLen is the fixed length of an embedded next-hop address.
const AddrLen = 32

// gcmOverhead is nonce (12) + tag (16) per AEAD seal.
const gcmOverhead = 28

// Seal encrypts plaintext with a 32-byte AES-256-GCM key.
// Output layout: nonce (12) || ciphertext || tag (16).
func Seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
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
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// Open decrypts output produced by Seal.
func Open(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("fbbd: sealed input too short")
	}
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

// Cell is a fixed-size wire unit. The body carries a 2-byte big-endian
// length followed by the sealed payload, zero-padded to CellSize-1.
// The padding is wire-level only; the AEAD recovers the true length.
type Cell struct {
	Type byte
	Body [CellSize - 1]byte
}

// Marshal renders the cell as exactly CellSize bytes.
func (c Cell) Marshal() []byte {
	out := make([]byte, CellSize)
	out[0] = c.Type
	copy(out[1:], c.Body[:])
	return out
}

// UnmarshalCell reads exactly one cell from r.
func UnmarshalCell(r io.Reader) (Cell, error) {
	var c Cell
	buf := make([]byte, CellSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		return c, err
	}
	c.Type = buf[0]
	copy(c.Body[:], buf[1:])
	return c, nil
}

// DeriveKey derives a 32-byte circuit key from an X25519 shared secret using
// HKDF-SHA256 (single extract-then-expand block; no external dependency).
func DeriveKey(shared, info []byte) []byte {
	extract := hmacSHA256(nil, shared)
	expand := hmacSHA256(extract, append(append([]byte{}, info...), 0x01))
	return expand[:32]
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// sealBody packs a sealed payload into a cell body (length-prefixed, padded).
func sealBody(sealed []byte) ([CellSize - 1]byte, error) {
	var body [CellSize - 1]byte
	if len(sealed) > CellSize-1-2 {
		return body, errors.New("fbbd: sealed payload too large for one cell")
	}
	body[0] = byte(len(sealed) >> 8)
	body[1] = byte(len(sealed))
	copy(body[2:], sealed)
	return body, nil
}

// unsealBody extracts the sealed payload from a cell body.
func unsealBody(body [CellSize - 1]byte) ([]byte, error) {
	n := int(body[0])<<8 | int(body[1])
	if n < gcmOverhead || n > len(body)-2 {
		return nil, errors.New("fbbd: bad body length")
	}
	return body[2 : 2+n], nil
}