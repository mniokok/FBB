package fbbd

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"net"
)

// Hop is one layer of the path as chosen by the client (Tor-style: the
// client knows every hop address and its static DH public key).
type Hop struct {
	NextAddr string // address of the next hop; "" for the exit
	DHPub    []byte // 32-byte X25519 public key of this hop
}

// BuildCircuitPayload builds the circuit for the given path. It returns the
// CREATE body (the client's ephemeral public key for the entry hop, followed
// by the api key) and the first DATA body (sealed for the entry). Each hop
// gets its own ephemeral X25519 keypair; the circuit key is HKDF(DH(client, hop)).
func BuildCircuitPayload(payload []byte, hops []Hop, apiKey string) (createBody, dataBody []byte, err error) {
	if len(hops) == 0 {
		return nil, nil, errors.New("fbbd: empty path")
	}
	privs := make([]*ecdh.PrivateKey, len(hops))
	keys := make([][]byte, len(hops))
	for i, h := range hops {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		privs[i] = priv
		pub, err := ecdh.X25519().NewPublicKey(h.DHPub)
		if err != nil {
			return nil, nil, err
		}
		shared, err := priv.ECDH(pub)
		if err != nil {
			return nil, nil, err
		}
		keys[i] = DeriveKey(shared, []byte("fbb-m2"))
	}

	// Build layers from the inside out.
	// Exit layer plaintext: [zero address][payload].
	sealed := payload
	plain := make([]byte, 0, AddrLen+len(sealed))
	var zero [AddrLen]byte
	plain = append(plain, zero[:]...)
	plain = append(plain, sealed...)
	sealed, err = Seal(keys[len(hops)-1], plain)
	if err != nil {
		return nil, nil, err
	}
	// Intermediate/entry layer plaintext:
	// [next address][next client ephemeral public key][sealed remainder].
	for i := len(hops) - 2; i >= 0; i-- {
		plain := make([]byte, 0, AddrLen+32+len(sealed))
		var addr [AddrLen]byte
		copy(addr[:], hops[i].NextAddr)
		plain = append(plain, addr[:]...)
		plain = append(plain, privs[i+1].PublicKey().Bytes()...)
		plain = append(plain, sealed...)
		sealed, err = Seal(keys[i], plain)
		if err != nil {
			return nil, nil, err
		}
	}

	create := Cell{Type: TypeCreate}
	copy(create.Body[:], privs[0].PublicKey().Bytes())
	copy(create.Body[32:], apiKey)
	body, err := sealBody(sealed)
	if err != nil {
		return nil, nil, err
	}
	data := Cell{Type: TypeData, Body: body}
	return create.Body[: 32+len(apiKey)], data.Body[:], nil
}

// SendClientPayload builds the circuit for the given hops and sends it to
// the entry hop: CREATE (client's ephemeral public key + api key) then DATA.
func SendClientPayload(entryAddr string, payload []byte, hops []Hop, apiKey string) error {
	createBody, dataBody, err := BuildCircuitPayload(payload, hops, apiKey)
	if err != nil {
		return err
	}
	conn, err := net.Dial("tcp", entryAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	create := Cell{Type: TypeCreate}
	copy(create.Body[:], createBody)
	if _, err := conn.Write(create.Marshal()); err != nil {
		return err
	}
	data := Cell{Type: TypeData}
	copy(data.Body[:], dataBody)
	_, err = conn.Write(data.Marshal())
	return err
}