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

	"fbbd"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address to listen on (host:port)")
	next := flag.String("next", "", "next hop address (host:port); empty = exit node")
	keyHex := flag.String("key", "", "32-byte hop key, hex-encoded")
	exit := flag.Bool("exit", false, "mark this node as the exit (deliver payload to stdout)")
	flag.Parse()

	key, err := hex.DecodeString(*keyHex)
	if err != nil {
		log.Fatalf("fbbnode: bad key: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cfg := fbbd.NodeConfig{
		ListenAddr: *listen,
		NextAddr:   *next,
		Key:        key,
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