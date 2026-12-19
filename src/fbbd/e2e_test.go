package fbbd

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

// startNode binds the listener synchronously (so the address is known before
// serving starts) and runs the node in a goroutine.
func startNode(t *testing.T, ctx context.Context, cfg NodeConfig) string {
	t.Helper()
	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		t.Fatalf("listen %s: %v", cfg.ListenAddr, err)
	}
	t.Cleanup(func() { l.Close() })
	go RunNodeWithListener(ctx, l, cfg)
	return l.Addr().String()
}

func TestCellFixedSize(t *testing.T) {
	c := Cell{Type: TypeData}
	if got := len(c.Marshal()); got != CellSize {
		t.Fatalf("cell size = %d, want %d", got, CellSize)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0xAB}, 32)
	plain := []byte("fbb onion layer")
	sealed, err := Seal(key, plain)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := Open(key, sealed)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round trip mismatch: %q != %q", got, plain)
	}

	wrong := bytes.Repeat([]byte{0xCD}, 32)
	if _, err := Open(wrong, sealed); err == nil {
		t.Fatal("Open with wrong key should fail")
	}
}

// TestEndToEndThreeHops runs entry -> middle -> exit in-process and checks
// the exit receives the exact payload.
func TestEndToEndThreeHops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	k1 := bytes.Repeat([]byte{0x11}, 32)
	k2 := bytes.Repeat([]byte{0x22}, 32)
	k3 := bytes.Repeat([]byte{0x33}, 32)

	// Exit first so its address is known, then middle, then entry.
	delivered := make(chan []byte, 1)
	exitAddr := startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   "",
		Key:        k3,
		OnDeliver:  func(p []byte) { delivered <- p },
	})

	midAddr := startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   exitAddr,
		Key:        k2,
	})

	entryAddr := startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   midAddr,
		Key:        k1,
	})

	payload := []byte("fbb m1: onion routing works end to end")
	hops := []Hop{
		{NextAddr: midAddr, Key: k1},
		{NextAddr: exitAddr, Key: k2},
		{NextAddr: "", Key: k3},
	}

	if err := SendClientPayload(entryAddr, payload, hops); err != nil {
		t.Fatalf("SendClientPayload: %v", err)
	}

	select {
	case got := <-delivered:
		if !bytes.Equal(got, payload) {
			t.Fatalf("delivered %q, want %q", got, payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for delivery")
	}
}

// TestIntermediateSeesOnlyCiphertext checks that the payload string does not
// appear in the raw bytes a middle hop forwards.
func TestIntermediateSeesOnlyCiphertext(t *testing.T) {
	k1 := bytes.Repeat([]byte{0x11}, 32)
	k2 := bytes.Repeat([]byte{0x22}, 32)
	k3 := bytes.Repeat([]byte{0x33}, 32)

	midAddr := "unused" // Wrap does not dial; it only builds layers
	payload := []byte("secret-plan-42")
	hops := []Hop{
		{NextAddr: midAddr, Key: k1},
		{NextAddr: midAddr, Key: k2},
		{NextAddr: "", Key: k3},
	}

	sealed, err := Wrap(payload, hops)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if bytes.Contains(sealed, payload) {
		t.Fatal("payload visible in outermost sealed layer")
	}

	// The middle layer (what the entry forwards) must also hide the payload.
	midSealed, err := Seal(k2, append(padAddrForTest(midAddr), payload...))
	if err != nil {
		t.Fatalf("Seal mid: %v", err)
	}
	if bytes.Contains(midSealed, payload) {
		t.Fatal("payload visible in middle sealed layer")
	}
}

func padAddrForTest(addr string) []byte {
	var b [AddrLen]byte
	copy(b[:], addr)
	return b[:]
}