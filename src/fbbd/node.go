package fbbd

import (
	"context"
	"crypto/ecdh"
	"errors"
	"log"
	"net"
	"strings"
	"time"
)

// NodeConfig configures one onion node.
type NodeConfig struct {
	ListenAddr string           // address to listen on (host:port)
	NextAddr   string           // next hop address (host:port); "" for the exit
	DHPriv     []byte           // 32-byte X25519 private key seed
	CoverEvery time.Duration    // cover-traffic interval; 0 disables
	OnDeliver  func([]byte)     // exit behavior: called with the final payload
	OnCover    func()           // called for each discarded cover cell
	Logger     *log.Logger      // optional
}

// RunNode serves until the context is cancelled.
func RunNode(ctx context.Context, cfg NodeConfig) error {
	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	return RunNodeWithListener(ctx, l, cfg)
}

// RunNodeWithListener serves on an already-bound listener. Use it when the
// caller needs the bound address before the server starts accepting.
func RunNodeWithListener(ctx context.Context, l net.Listener, cfg NodeConfig) error {
	dh, err := ecdh.X25519().NewPrivateKey(cfg.DHPriv)
	if err != nil {
		return errors.New("fbbd: invalid DH private key")
	}
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	if cfg.NextAddr != "" && cfg.CoverEvery > 0 {
		go coverTraffic(ctx, cfg.NextAddr, cfg.CoverEvery)
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleConn(conn, cfg, dh)
	}
}

// coverTraffic sends one cover cell to the next hop at a constant rate,
// independent of real traffic, so observers see uniform activity.
func coverTraffic(ctx context.Context, nextAddr string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			conn, err := net.Dial("tcp", nextAddr)
			if err != nil {
				continue
			}
			cell := Cell{Type: TypeCover}
			conn.Write(cell.Marshal())
			conn.Close()
		}
	}
}

func handleConn(conn net.Conn, cfg NodeConfig, dh *ecdh.PrivateKey) {
	defer conn.Close()
	var circKey []byte
	for {
		cell, err := UnmarshalCell(conn)
		if err != nil {
			return
		}
		switch cell.Type {
		case TypeCover:
			if cfg.OnCover != nil {
				cfg.OnCover()
			}
			return
		case TypeCreate, TypeKeyDist:
			if len(cell.Body) < 32 {
				return
			}
			pub, err := ecdh.X25519().NewPublicKey(cell.Body[:32])
			if err != nil {
				return
			}
			shared, err := dh.ECDH(pub)
			if err != nil {
				return
			}
			circKey = DeriveKey(shared, []byte("fbb-m2"))
			// For TypeCreate, bytes after the public key are the client's
			// api key (billing identifier, no personal data). Accepted and
			// ignored for now; no logs keep it that way.
		case TypeData:
			if circKey == nil {
				return
			}
			sealed, err := unsealBody(cell.Body)
			if err != nil {
				return
			}
			plain, err := Open(circKey, sealed)
			if err != nil {
				return
			}
			if len(plain) < AddrLen {
				return
			}
			nextAddr := strings.TrimRight(string(plain[:AddrLen]), "\x00")
			rest := plain[AddrLen:]
			if nextAddr == "" {
				// Exit hop: deliver the final payload.
				if cfg.OnDeliver != nil {
					cfg.OnDeliver(rest)
				}
				return
			}
			if len(rest) < 32 {
				return
			}
			// rest = next client ephemeral public key || sealed remainder.
			if err := forward(nextAddr, rest[:32], rest[32:]); err != nil {
				if cfg.Logger != nil {
					cfg.Logger.Printf("fbbd: forward to %s: %v", nextAddr, err)
				}
				return
			}
		default:
			return
		}
	}
}

// forward dials addr, sends the next hop's client public key (KEYDIST),
// then the sealed remainder (DATA).
func forward(addr string, nextPub, sealed []byte) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	kd := Cell{Type: TypeKeyDist}
	copy(kd.Body[:], nextPub)
	if _, err := conn.Write(kd.Marshal()); err != nil {
		return err
	}
	body, err := sealBody(sealed)
	if err != nil {
		return err
	}
	data := Cell{Type: TypeData, Body: body}
	_, err = conn.Write(data.Marshal())
	return err
}