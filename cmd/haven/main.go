// Command haven is a person's way into Haven: the assets, an asset's timeline,
// a recovery plan, the decision on it, and the recovery.
//
//	haven assets
//	haven timeline ASSET [-n 40]
//	haven plan ASSET                 make a plan; it restores nothing
//	haven show ASSET [SEQ] [-all]    a plan, the latest if no SEQ
//	haven approve ASSET SEQ CODE [-review]
//	haven refuse ASSET SEQ CODE
//	haven recovery ASSET
//	haven dismiss ASSET              the incident, and the code to dismiss it with
//	haven dismiss ASSET CODE -reason "why" [-teach=false]
//	haven report ASSET               the incident report, in Markdown
//
// The control plane is HAVEN_SERVER (http://127.0.0.1:17800 if unset), and the
// operator's token HAVEN_OPERATOR_TOKEN (from haven-server operator add).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/internal/buildinfo"
)

const usage = `usage:
  haven assets
  haven timeline ASSET [-n 40]
  haven plan ASSET                 make a plan; it restores nothing
  haven show ASSET [SEQ] [-all]    a plan, the latest if no SEQ
  haven approve ASSET SEQ CODE [-review]
  haven refuse ASSET SEQ CODE
  haven recovery ASSET
  haven dismiss ASSET              the incident, and the code to dismiss it with
  haven dismiss ASSET CODE -reason "why" [-teach=false]
  haven report ASSET               the incident report, in Markdown
`

type client struct {
	server, token string
	http          *http.Client
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if v := os.Args[1]; v == "-version" || v == "--version" || v == "version" {
		fmt.Println(buildinfo.String("haven"))
		return
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	n := fs.Int("n", 40, "how many records")
	all := fs.Bool("all", false, "every file, not only the first 60")
	review := fs.Bool("review", false, "approve the tree with the files waiting for review")
	reason := fs.String("reason", "", "why the incident is a false alarm")
	teach := fs.Bool("teach", true, "let the baseline learn that the change dismissed is normal")
	args := parse(fs, os.Args[2:])
	c := client{server: strings.TrimRight(os.Getenv("HAVEN_SERVER"), "/"), token: os.Getenv("HAVEN_OPERATOR_TOKEN"), http: &http.Client{Timeout: 5 * time.Minute}}
	if c.server == "" {
		c.server = "http://127.0.0.1:17800"
	}
	if c.token == "" {
		fail(errors.New("HAVEN_OPERATOR_TOKEN is an operator's token (haven-server operator add)"))
	}
	need := func(k int) {
		if len(args) != k {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
	}
	var err error
	switch cmd {
	case "assets":
		need(0)
		err = c.assets()
	case "timeline":
		need(1)
		err = c.timeline(args[0], *n)
	case "plan":
		need(1)
		var p api.Plan
		if err = c.do("POST", api.Path(api.PlansPath, url.PathEscape(args[0]), ""), nil, &p); err == nil {
			showPlan(args[0], p, *all)
		}
	case "show":
		seq := "latest"
		if len(args) == 2 {
			seq = args[1]
		} else {
			need(1)
		}
		var p api.Plan
		if err = c.do("GET", api.Path(api.PlanPath, url.PathEscape(args[0]), url.PathEscape(seq)), nil, &p); err == nil {
			showPlan(args[0], p, *all)
		}
	case "approve", "refuse":
		need(3)
		if _, err = strconv.ParseInt(args[1], 10, 64); err != nil {
			fail(errors.New("SEQ is the plan's number"))
		}
		var p api.Plan
		d := api.Decision{Code: args[2], Approve: cmd == "approve", Review: *review}
		if err = c.do("POST", api.Path(api.DecisionPath, url.PathEscape(args[0]), args[1]), d, &p); err == nil {
			fmt.Printf("%sd: %d of %d approvals\n", cmd, approvals(p), p.Needed)
			if p.Decidable != "" {
				fmt.Println(api.Printable(p.Decidable))
			}
		}
	case "recovery":
		need(1)
		err = c.recovery(args[0])
	case "dismiss":
		switch len(args) {
		case 1:
			err = c.dismissal(args[0])
		case 2:
			d := api.Dismiss{Code: args[1], Reason: *reason, Teach: teach}
			var v api.Dismissal
			if err = c.do("POST", api.Path(api.DismissalPath, url.PathEscape(args[0]), ""), d, &v); err == nil {
				showDismissal(args[0], v)
			}
		default:
			need(1)
		}
	case "report":
		need(1)
		err = c.report(args[0])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fail(err)
	}
}

// parse reads flags wherever they are among the arguments.
func parse(fs *flag.FlagSet, args []string) []string {
	var rest []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return rest
		}
		rest, args = append(rest, args[0]), args[1:]
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "haven:", api.Printable(err.Error()))
	os.Exit(1)
}

func (c client) do(method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.server+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e api.Error
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("%s", resp.Status)
	}
	return json.Unmarshal(raw, out)
}

func (c client) assets() error {
	var as []api.Asset
	if err := c.do("GET", api.AssetsPath, nil, &as); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ASSET\tHOST\tPATH\tVERDICT\tSCORE\tNEWEST\tINCIDENT\tRECOVERY")
	for _, a := range as {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", api.Printable(a.Name), api.Printable(a.Host), api.Printable(a.Path),
			or(a.Verdict), a.Score, stamp(a.At), or(a.Incident), or(a.Recovery))
	}
	return w.Flush()
}

func (c client) timeline(name string, n int) error {
	var tl api.Timeline
	if err := c.do("GET", api.Path(api.TimelinePath, url.PathEscape(name), "")+"?limit="+strconv.Itoa(n), nil, &tl); err != nil {
		return err
	}
	for i := len(tl.Events) - 1; i >= 0; i-- {
		e := tl.Events[i]
		fmt.Printf("%5d  %s  %-9s  %s\n", e.Seq, stamp(e.At), e.Kind, api.Printable(e.Says))
		for _, d := range e.Details {
			fmt.Printf("%28s- %s\n", "", api.Printable(d))
		}
	}
	if tl.More {
		fmt.Println("(older records not shown: -n for more)")
	}
	return nil
}

func showPlan(name string, p api.Plan, all bool) {
	r := p.Record
	fmt.Printf("plan %d, made %s, from the clean point %s\n", p.Seq, stamp(p.At), r.Base)
	fmt.Printf("  %d files restored; %d taken from after the clean point; %d put back; %d waiting for review\n", r.Files, r.Later, r.Restored, r.Waiting)
	fmt.Printf("  %d files differ from the newest snapshot (%d bytes of it)\n", r.Differ, r.Bytes)
	shown := 0
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "\n  ACTION\tFILE\tWHY")
	for _, it := range p.Items {
		if !all && shown == 60 {
			fmt.Fprintf(w, "  …\t%d more: -all for every file\t\n", len(p.Items)-shown)
			break
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\n", it.Action, api.Printable(it.Path), api.Printable(it.Why))
		shown++
	}
	w.Flush()
	fmt.Println()
	for _, d := range p.Decisions {
		verb := "refused"
		if d.Approve {
			verb = "approved"
		}
		fmt.Printf("  %s %s\n", api.Printable(d.Operator), verb)
	}
	if p.Decidable != "" {
		fmt.Println("  cannot be decided on:", api.Printable(p.Decidable))
		return
	}
	fmt.Printf("  approve with: haven approve %s %d %s   (%d of %d approvals)\n", api.Printable(name), p.Seq, p.Code, approvals(p), p.Needed)
}

func approvals(p api.Plan) int {
	n := 0
	for _, d := range p.Decisions {
		if d.Approve {
			n++
		}
	}
	return n
}

func (c client) dismissal(name string) error {
	var v api.Dismissal
	if err := c.do("GET", api.Path(api.DismissalPath, url.PathEscape(name), ""), nil, &v); err != nil {
		return err
	}
	showDismissal(name, v)
	return nil
}

func showDismissal(name string, v api.Dismissal) {
	if v.Code == "" {
		fmt.Println("no incident")
		return
	}
	fmt.Printf("incident %s on %s %s\n", v.Incident.Status, api.Printable(name), strings.TrimSpace(api.Printable(v.Incident.Outcome)))
	for _, w := range v.Incident.Why {
		fmt.Printf("  %s\n", api.Printable(w))
	}
	fmt.Printf("  snapshots not judged clean: %d, held until %s unless renewed\n", v.Covers, stamp(v.HoldUntil))
	for _, a := range v.Approvals {
		fmt.Printf("  %s says it is a false alarm: %s\n", api.Printable(a.Operator), api.Printable(a.Reason))
	}
	if v.Dismissable != "" {
		fmt.Printf("  it cannot be dismissed: %s\n", api.Printable(v.Dismissable))
		return
	}
	fmt.Printf("  dismiss with: haven dismiss %s %s -reason \"why\"   (%d of %d approvals)\n", api.Printable(name), v.Code, len(v.Approvals), v.Needed)
}

func (c client) recovery(name string) error {
	var r api.Recovery
	if err := c.do("GET", api.Path(api.RecoveryPath, url.PathEscape(name), ""), nil, &r); err != nil {
		return err
	}
	if len(r.Steps) == 0 {
		fmt.Println("no recovery")
		return nil
	}
	last := r.Steps[len(r.Steps)-1]
	fmt.Printf("recovery %s of the plan at %d\n  target   %s\n  room     %s\n  old tree %s\n", last.ID, last.Plan,
		api.Printable(last.Target), api.Printable(last.Room), api.Printable(last.Old))
	for _, s := range r.Steps {
		fmt.Printf("  %-9s", s.Step)
		if s.Verdict != "" {
			fmt.Printf("  the analyzer: %s, score %d", s.Verdict, s.Score)
		}
		fmt.Println()
		for _, w := range s.Why {
			fmt.Printf("             %s\n", api.Printable(w))
		}
	}
	return nil
}

func (c client) report(name string) error {
	req, err := http.NewRequest("GET", c.server+api.Path(api.ReportPath, url.PathEscape(name), ""), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e api.Error
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return errors.New(resp.Status)
	}
	for _, l := range strings.Split(string(raw), "\n") {
		fmt.Println(api.Printable(l))
	}
	return nil
}

func or(s string) string {
	if s == "" {
		return "-"
	}
	return api.Printable(s)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}
