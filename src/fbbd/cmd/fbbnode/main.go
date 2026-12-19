// Command fbbnode runs one FBB onion node.
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/mniokok/FBB/src/fbbd"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address to listen on (host:port)")
	next := flag.String("next", "", "next hop address (host:port); empty = exit node")
	dhpriv := flag.String("dhpriv", "", "32-byte X25519 private key seed, hex-encoded")
	cover := flag.Duration("cover", 200*time.Millisecond, "cover-traffic interval (0 disables)")
	exit := flag.Bool("exit", false, "mark this node as the exit (deliver payload to stdout)")
	flag.Parse()

	priv, err := hex.DecodeString(*dhpriv)
	if err != nil {
		log.Fatalf("fbbnode: bad dhpriv: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cfg := fbbd.NodeConfig{
		ListenAddr: *listen,
		NextAddr:   *next,
		DHPriv:     priv,
		CoverEvery: *cover,
		Logger:     log.Default(),
	}
	if *exit {
		cfg.OnDeliver = func(p []byte) {
			fmt.Printf("delivered: %s\n", p)
		}
	}

	if err := fbbd.RunNode(ctx, cfg); err != nil {
		log.Fatalf("fbbnode: %v", err)
	}
}