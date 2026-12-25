// Command haven-sim runs Haven's evaluation: every attack and every noise on every
// workload, each snapshot judged by the analyzer, and prints the tables.
//
//	haven-sim [-seeds 3] [-profile office] [-attack in-place] [-noise vault]
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/internal/buildinfo"
	"github.com/Vasant18/haven/sim"
)

func main() {
	log.SetFlags(0)
	seeds := flag.Int("seeds", 3, "runs per cell, each with its own seed")
	profile := flag.String("profile", "", "only this workload")
	attack := flag.String("attack", "", "only this attack (and no noise)")
	noise := flag.String("noise", "", "only this noise (and no attack)")
	sens := flag.String("sensitivity", "normal", "low, normal or high")
	list := flag.Bool("list", false, "list the workloads, attacks and noises, and exit")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *version {
		fmt.Println(buildinfo.String("haven-sim"))
		return
	}
	if *list {
		for _, p := range sim.Profiles {
			fmt.Printf("profile  %-18s %s\n", p.Name, p.Says)
		}
		for _, a := range sim.Attacks {
			fmt.Printf("attack   %-18s %s\n", a.Name, a.Says)
		}
		for _, n := range sim.Noises {
			fmt.Printf("noise    %-18s %s\n", n.Name, n.Says)
		}
		return
	}
	var ps []sim.Profile
	for _, p := range sim.Profiles {
		if *profile == "" || p.Name == *profile {
			ps = append(ps, p)
		}
	}
	var as []sim.Attack
	var ns []sim.Noise
	if *noise == "" {
		for _, a := range sim.Attacks {
			if *attack == "" || a.Name == *attack {
				as = append(as, a)
			}
		}
	}
	if *attack == "" {
		for _, n := range sim.Noises {
			if *noise == "" || n.Name == *noise {
				ns = append(ns, n)
			}
		}
	}
	if len(ps) == 0 || *attack != "" && len(as) == 0 || *noise != "" && len(ns) == 0 {
		log.Fatal("no such workload, attack or noise (-list lists them)")
	}
	var ss []uint64
	for i := range *seeds {
		ss = append(ss, uint64(i+1))
	}
	start := time.Now()
	ev, err := sim.Evaluate(ss, sim.Options{Warm: 24, After: 30, Sensitivity: asset.Sensitivity(*sens)}, ps, as, ns)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(ev.Markdown())
	fmt.Fprintf(os.Stderr, "%d runs in %v\n", len(ev.Attacks)+len(ev.Noises)+len(ev.Quiet), time.Since(start).Round(time.Second))
}
