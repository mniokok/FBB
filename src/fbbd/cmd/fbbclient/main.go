// Command fbbclient sends one payload through a client-chosen path.
package main

import (
	"encoding/hex"
	"flag"
	"log"
	"strings"

	"fbbd"
)

func main() {
	entry := flag.String("entry", "127.0.0.1:8001", "entry hop address (host:port)")
	path := flag.String("path", "", "comma-separated hop addresses, entry first")
	keys := flag.String("keys", "", "comma-separated 32-byte hop keys, hex, entry first")
	payload := flag.String("payload", "hello via fbb", "payload to send")
	flag.Parse()

	addrs := strings.Split(*path, ",")
	keyHexes := strings.Split(*keys, ",")
	if len(addrs) == 0 || len(addrs) != len(keyHexes) {
		log.Fatalf("fbbclient: -path and -keys must have the same number of entries")
	}

	hops := make([]fbbd.Hop, len(addrs))
	for i := range addrs {
		k, err := hex.DecodeString(strings.TrimSpace(keyHexes[i]))
		if err != nil {
			log.Fatalf("fbbclient: bad key %d: %v", i, err)
		}
		next := ""
		if i < len(addrs)-1 {
			next = strings.TrimSpace(addrs[i+1])
		}
		hops[i] = fbbd.Hop{NextAddr: next, Key: k}
	}

	if err := fbbd.SendClientPayload(*entry, []byte(*payload), hops); err != nil {
		log.Fatalf("fbbclient: %v", err)
	}
}