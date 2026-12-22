// Command haven-agent runs on a protected host: it takes the snapshots the
// control plane asks for, into ARK.
//
//	haven-agent -server http://127.0.0.1:17800 -host NAME -state DIR
//
// Its token is HAVEN_TOKEN (from haven-server host add); the ARK cluster is
// ARK_META and ARK_TOKEN, as for ARK's own command.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Vasant18/haven/agent"
	"github.com/Vasant18/haven/cluster"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("haven-agent: ")
	srv := flag.String("server", "http://127.0.0.1:17800", "the control plane")
	host := flag.String("host", "", "this host's name, as registered with haven-server host add")
	state := flag.String("state", "", "the agent's own directory, for its stat cache")
	full := flag.Int("full-every", 24, "read every file every this many snapshots")
	flag.Parse()
	token, urls, arkToken := os.Getenv("HAVEN_TOKEN"), os.Getenv("ARK_META"), os.Getenv("ARK_TOKEN")
	switch {
	case *host == "" || *state == "":
		log.Fatal("-host and -state are needed")
	case token == "":
		log.Fatal("HAVEN_TOKEN is the agent's token")
	case urls == "" || arkToken == "":
		log.Fatal("ARK_META and ARK_TOKEN say where the ARK cluster is")
	}
	if err := os.MkdirAll(*state, 0o700); err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	agent.Run(ctx, agent.Config{Server: *srv, Token: token, Host: *host, Conn: cluster.Dial(strings.Split(urls, ","), arkToken), State: *state, FullEvery: *full})
}
