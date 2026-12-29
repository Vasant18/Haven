// Command haven-mcp is Haven's MCP server for an investigator, on standard input
// and output: a WAYNE agent, or any MCP client, runs it as a subprocess.
//
//	HAVEN_READ_TOKEN=hvr_… haven-mcp [-server http://127.0.0.1:17800]
//
// The token is a reader's (haven-server reader add): it can read everything a
// person can and give an account of an incident, and nothing else.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/internal/buildinfo"
	"github.com/Vasant18/haven/investigator"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("haven-mcp: ")
	srv := flag.String("server", "http://127.0.0.1:17800", "the control plane")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *version {
		fmt.Println(buildinfo.String("haven-mcp"))
		return
	}
	token := os.Getenv("HAVEN_READ_TOKEN")
	if token == "" {
		log.Fatal("HAVEN_READ_TOKEN is a reader's token (haven-server reader add)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := investigator.Serve(ctx, os.Stdin, os.Stdout, investigator.API{Server: *srv, Token: token}); err != nil {
		log.Fatal(api.Printable(err.Error()))
	}
}
