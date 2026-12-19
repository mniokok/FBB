package fbbd

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"net"
	"sync/atomic"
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

// TestEndToEndThreeHops runs entry -> middle -> exit in-process with
// per-circuit DH key derivation and checks the exit receives the payload.
func TestEndToEndThreeHops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	privs := make([][]byte, 3)
	pubs := make([][]byte, 3)
	for i := range privs {
		privs[i] = bytes.Repeat([]byte{byte(0x11 + i)}, 32)
		k, err := ecdh.X25519().NewPrivateKey(privs[i])
		if err != nil {
			t.Fatalf("newpriv: %v", err)
		}
		pubs[i] = k.PublicKey().Bytes()
	}

	delivered := make(chan []byte, 1)
	exitAddr := startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   "",
		DHPriv:     privs[2],
		OnDeliver:  func(p []byte) { delivered <- p },
	})
	midAddr := startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   exitAddr,
		DHPriv:     privs[1],
	})
	entryAddr := startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   midAddr,
		DHPriv:     privs[0],
	})

	payload := []byte("fbb m2: DH-derived circuit keys end to end")
	hops := []Hop{
		{NextAddr: midAddr, DHPub: pubs[0]},
		{NextAddr: exitAddr, DHPub: pubs[1]},
		{NextAddr: "", DHPub: pubs[2]},
	}

	if err := SendClientPayload(entryAddr, payload, hops, ""); err != nil {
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

// TestCoverTraffic checks that cover cells flow at a constant rate with no
// client traffic.
func TestCoverTraffic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var covers atomic.Int64
	priv := bytes.Repeat([]byte{0x42}, 32)

	exitAddr := startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   "",
		DHPriv:     priv,
		OnCover:    func() { covers.Add(1) },
	})
	midAddr := startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   exitAddr,
		DHPriv:     priv,
		CoverEvery: 50 * time.Millisecond,
	})
	startNode(t, ctx, NodeConfig{
		ListenAddr: "127.0.0.1:0",
		NextAddr:   midAddr,
		DHPriv:     priv,
		CoverEvery: 50 * time.Millisecond,
	})

	time.Sleep(350 * time.Millisecond)
	if got := covers.Load(); got < 3 {
		t.Fatalf("cover cells received = %d, want >= 3", got)
	}
}

// TestIntermediateSeesOnlyCiphertext checks the payload does not appear in
// the raw circuit bytes built for the path.
func TestIntermediateSeesOnlyCiphertext(t *testing.T) {
	priv := bytes.Repeat([]byte{0x55}, 32)
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		t.Fatalf("newpriv: %v", err)
	}
	pub := k.PublicKey().Bytes()

	payload := []byte("secret-plan-42")
	hops := []Hop{
		{NextAddr: "a:1", DHPub: pub},
		{NextAddr: "b:2", DHPub: pub},
		{NextAddr: "", DHPub: pub},
	}

	createBody, dataBody, err := BuildCircuitPayload(payload, hops, "")
	if err != nil {
		t.Fatalf("BuildCircuitPayload: %v", err)
	}
	if bytes.Contains(dataBody, payload) {
		t.Fatal("payload visible in circuit bytes")
	}
	if len(createBody) != 32 {
		t.Fatalf("create body length = %d, want 32", len(createBody))
	}

	// With an api key, the CREATE body carries it after the public key.
	createBody, _, err = BuildCircuitPayload(payload, hops, "fbb-test-key")
	if err != nil {
		t.Fatalf("BuildCircuitPayload: %v", err)
	}
	if len(createBody) != 32+len("fbb-test-key") {
		t.Fatalf("create body length = %d, want %d", len(createBody), 32+len("fbb-test-key"))
	}
	if !bytes.Equal(createBody[32:], []byte("fbb-test-key")) {
		t.Fatal("api key not carried in CREATE body")
	}
}