package fbbd

import "net"

// Hop is one layer of the path as chosen by the client (Tor-style: the
// client knows every hop address and negotiates its key).
type Hop struct {
	NextAddr string // address of the next hop; "" for the exit
	Key      []byte // 32-byte key for this layer
}

// Wrap builds the nested sealed payload for a path entry -> ... -> exit.
// Layers are applied from the inside out, so the outermost layer belongs to
// the entry hop. Each layer's plaintext is: padded next-hop address || the
// next layer's sealed payload.
func Wrap(payload []byte, hops []Hop) ([]byte, error) {
	sealed := payload
	for i := len(hops) - 1; i >= 0; i-- {
		plain := make([]byte, 0, AddrLen+len(sealed))
		var addr [AddrLen]byte
		copy(addr[:], hops[i].NextAddr)
		plain = append(plain, addr[:]...)
		plain = append(plain, sealed...)
		s, err := Seal(hops[i].Key, plain)
		if err != nil {
			return nil, err
		}
		sealed = s
	}
	return sealed, nil
}

// SendClientPayload wraps payload for the given hops and sends it to the
// entry hop. Returns after the cell has been written.
func SendClientPayload(entryAddr string, payload []byte, hops []Hop) error {
	sealed, err := Wrap(payload, hops)
	if err != nil {
		return err
	}
	conn, err := net.Dial("tcp", entryAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	body, err := sealBody(sealed)
	if err != nil {
		return err
	}
	cell := Cell{Type: TypeData, Body: body}
	_, err = conn.Write(cell.Marshal())
	return err
}