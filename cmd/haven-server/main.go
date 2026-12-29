// Command haven-server is Haven's control plane.
//
//	haven-server init -dir DIR
//	haven-server host add -dir DIR NAME
//	haven-server operator add -dir DIR NAME
//	haven-server reader add -dir DIR NAME
//	haven-server asset put -dir DIR FILE.json
//	haven-server asset list -dir DIR
//	haven-server run -dir DIR [-listen 127.0.0.1:17800]
//	haven-server ledger -dir DIR [-verify] ASSET
//
// The ARK cluster is ARK_META (its metadata replicas, as url,...) and ARK_TOKEN,
// as for ARK's own command; ARK_PUT_TOKEN is a put-only token the storage nodes
// take (ARK_PUT_TOKENS), which the agents are given in their tasks. The control
// plane is the one holder of the cluster token.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/cluster"
	"github.com/Vasant18/haven/internal/buildinfo"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/server"
)

const usage = `usage:
  haven-server init -dir DIR
  haven-server host add -dir DIR NAME
  haven-server operator add -dir DIR NAME      (a person who may approve recoveries)
  haven-server reader add -dir DIR NAME        (one who may read, and give an account: an investigator)
  haven-server asset put -dir DIR FILE.json   (- for standard input)
  haven-server asset list -dir DIR
  haven-server run -dir DIR [-listen ADDR] [-poll 5s]
  haven-server ledger -dir DIR [-verify] ASSET   an asset's ledger, read from ARK
`

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("haven-server: ")
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if v := os.Args[1]; v == "-version" || v == "--version" || v == "version" {
		fmt.Println(buildinfo.String("haven-server"))
		return
	}
	args := os.Args[1:]
	cmd := args[0]
	if (cmd == "host" || cmd == "asset" || cmd == "operator" || cmd == "reader") && len(args) > 1 {
		cmd, args = cmd+" "+args[1], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := fs.String("dir", "", "the control plane's directory")
	listen := fs.String("listen", "127.0.0.1:17800", "the address to serve the agents on")
	poll := fs.Duration("poll", 5*time.Second, "how often to read the catalog and the registry")
	verify := fs.Bool("verify", false, "read every piece of evidence, and check it")
	fs.Parse(args[1:])
	if *dir == "" {
		log.Fatal("-dir is needed")
	}
	var err error
	switch cmd {
	case "init":
		err = server.Init(*dir)
		if err == nil {
			key, _ := server.LedgerKey(*dir, false)
			fmt.Printf("a control plane in %s; its ledgers are signed by %x\n", *dir, key.Public)
		}
	case "host add":
		if fs.NArg() != 1 {
			log.Fatal("host add NAME")
		}
		var tok string
		if tok, err = server.AddHost(*dir, fs.Arg(0)); err == nil {
			fmt.Println(tok)
		}
	case "operator add":
		if fs.NArg() != 1 {
			log.Fatal("operator add NAME")
		}
		var tok string
		if tok, err = server.AddOperator(*dir, fs.Arg(0)); err == nil {
			fmt.Println(tok)
		}
	case "reader add":
		if fs.NArg() != 1 {
			log.Fatal("reader add NAME")
		}
		var tok string
		if tok, err = server.AddReader(*dir, fs.Arg(0)); err == nil {
			fmt.Println(tok)
		}
	case "asset put":
		if fs.NArg() != 1 {
			log.Fatal("asset put FILE.json")
		}
		err = putAsset(*dir, fs.Arg(0))
	case "asset list":
		err = listAssets(*dir)
	case "run":
		err = run(*dir, *listen, *poll)
	case "ledger":
		if fs.NArg() != 1 {
			log.Fatal("ledger ASSET")
		}
		err = showLedger(*dir, fs.Arg(0), *verify)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(api.Printable(err.Error()))
	}
}

func registry(dir string) (*asset.Registry, error) {
	return asset.OpenRegistry(filepath.Join(dir, "assets"))
}

func putAsset(dir, file string) error {
	var b []byte
	var err error
	if file == "-" {
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	} else {
		b, err = os.ReadFile(file)
	}
	if err != nil {
		return err
	}
	a, err := asset.Decode(b)
	if err != nil {
		return err
	}
	reg, err := registry(dir)
	if err != nil {
		return err
	}
	a, err = reg.Put(a)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(a, "", "  ")
	fmt.Printf("%s\n", out)
	return nil
}

func assetLine(a asset.Asset) string {
	return api.Printable(fmt.Sprintf("%-24s %-16s every %-8v %s", a.Name, a.Host, a.Policy.Every, a.Path))
}

func listAssets(dir string) error {
	reg, err := registry(dir)
	if err != nil {
		return err
	}
	for _, a := range reg.List() {
		fmt.Println(assetLine(a))
	}
	return nil
}

func arkConn() (*cluster.Conn, error) {
	urls, token := os.Getenv("ARK_META"), os.Getenv("ARK_TOKEN")
	if urls == "" || token == "" {
		return nil, errors.New("ARK_META and ARK_TOKEN say where the ARK cluster is")
	}
	return cluster.Dial(strings.Split(urls, ","), token), nil
}

func run(dir, listen string, poll time.Duration) error {
	conn, err := arkConn()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	put := os.Getenv("ARK_PUT_TOKEN")
	if put == "" {
		return errors.New("ARK_PUT_TOKEN is the put-only token the storage nodes take, for the agents")
	}
	s, err := server.Open(ctx, server.Config{Dir: dir, Conn: conn, Poll: poll, PutToken: put})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	go s.Run(ctx)
	log.Printf("serving agents on %s", ln.Addr())
	if err := hs.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ledgerLine is one record as a line of terminal text: what the record holds
// came from agents and may hold anything.
func ledgerLine(r ledger.Record) string {
	var ev []string
	for _, e := range r.Evidence {
		ev = append(ev, fmt.Sprintf("%s (%d bytes)", e.Name, e.Size))
	}
	extra := ""
	if len(ev) > 0 {
		extra = "  + " + strings.Join(ev, ", ")
	}
	return api.Printable(fmt.Sprintf("%5d  %s  %-9s %s%s", r.Seq, r.At.Format(time.RFC3339), r.Kind, r.Body, extra))
}

// showLedger prints an asset's ledger as ARK has it, one record a line. It changes
// nothing.
func showLedger(dir, name string, verify bool) error {
	if err := asset.CheckName(name); err != nil {
		return err
	}
	conn, err := arkConn()
	if err != nil {
		return err
	}
	ctx := context.Background()
	b, err := ledger.NewARK(ctx, conn, asset.LedgerSet(name), ledger.ARKOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	key, err := server.LedgerKey(dir, false)
	if err != nil {
		return err
	}
	l, err := ledger.Open(ctx, b, name, key)
	if err != nil {
		return err
	}
	for _, r := range l.Records() {
		fmt.Println(ledgerLine(r))
	}
	fmt.Printf("head %s, %d records\n", l.Head(), l.Len())
	if verify {
		v, err := l.Verify(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("verified: %d records, %d pieces of evidence\n", v.Records, v.Evidence)
	}
	return nil
}
