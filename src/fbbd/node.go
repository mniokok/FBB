package fbbd

import (
	"context"
	"errors"
	"log"
	"net"
	"strings"
)

// NodeConfig configures one onion node.
type NodeConfig struct {
	ListenAddr string           // address to listen on (host:port)
	NextAddr   string           // next hop address (host:port); "" for the exit
	Key        []byte           // 32-byte AES-256-GCM key
	OnDeliver  func([]byte)     // exit behavior: called with the final payload
	Logger     *log.Logger      // optional; defaults to log.Default()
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
	if len(cfg.Key) != 32 {
		return errors.New("fbbd: key must be 32 bytes")
	}
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleConn(conn, cfg)
	}
}

func handleConn(conn net.Conn, cfg NodeConfig) {
	defer conn.Close()
	for {
		cell, err := UnmarshalCell(conn)
		if err != nil {
			return // client gone
		}
		sealed, err := unsealBody(cell.Body)
		if err != nil {
			return
		}
		plain, err := Open(cfg.Key, sealed)
		if err != nil {
			return // wrong key or tampered cell
		}
		if len(plain) < AddrLen {
			return
		}
		nextAddr := strings.TrimRight(string(plain[:AddrLen]), "\x00")
		remainder := plain[AddrLen:]

		if nextAddr == "" {
			// Exit hop: deliver the final payload.
			if cfg.OnDeliver != nil {
				cfg.OnDeliver(remainder)
			}
			return
		}
		if err := DialCell(nextAddr, remainder); err != nil {
			if cfg.Logger != nil {
				cfg.Logger.Printf("fbbd: forward to %s: %v", nextAddr, err)
			}
			return
		}
	}
}

// DialCell connects to addr and sends one cell carrying the sealed remainder.
func DialCell(addr string, sealed []byte) error {
	conn, err := net.Dial("tcp", addr)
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