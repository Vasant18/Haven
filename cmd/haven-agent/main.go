// Command haven-agent runs on a protected host: it takes the snapshots the
// control plane asks for, into ARK.
//
//	haven-agent -server http://127.0.0.1:17800 -host NAME -state DIR
//
// Its token is HAVEN_TOKEN (from haven-server host add). It needs nothing of
// ARK's: each task says where the chunks go, with a put-only token, and the
// control plane commits the snapshot.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/Vasant18/haven/agent"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("haven-agent: ")
	srv := flag.String("server", "http://127.0.0.1:17800", "the control plane")
	host := flag.String("host", "", "this host's name, as registered with haven-server host add")
	state := flag.String("state", "", "the agent's own directory, for its stat cache")
	full := flag.Int("full-every", 24, "read every file every this many snapshots")
	flag.Parse()
	token := os.Getenv("HAVEN_TOKEN")
	switch {
	case *host == "" || *state == "":
		log.Fatal("-host and -state are needed")
	case token == "":
		log.Fatal("HAVEN_TOKEN is the agent's token")
	}
	if err := os.MkdirAll(*state, 0o700); err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	agent.Run(ctx, agent.Config{Server: *srv, Token: token, Host: *host, State: *state, FullEvery: *full})
}
