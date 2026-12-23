package investigator

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"

	"github.com/Vasant18/haven/api"
)

// session runs the server over pipes against an API, and sends it requests.
type session struct {
	t   *testing.T
	in  *io.PipeWriter
	out *bufio.Scanner
	id  int
}

func start(t *testing.T, h http.Handler) *session {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Serve(ctx, inR, outW, API{Server: srv.URL, Token: "hvr_test"})
		outW.Close()
	}()
	t.Cleanup(func() { inW.Close(); cancel(); <-done })
	sc := bufio.NewScanner(outR)
	sc.Buffer(nil, 4<<20)
	return &session{t: t, in: inW, out: sc}
}

func (s *session) call(method string, params any) map[string]any {
	s.t.Helper()
	s.id++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": s.id, "method": method, "params": params})
	if _, err := s.in.Write(append(b, '\n')); err != nil {
		s.t.Fatal(err)
	}
	if !s.out.Scan() {
		s.t.Fatal("no answer")
	}
	var r map[string]any
	if err := json.Unmarshal(s.out.Bytes(), &r); err != nil {
		s.t.Fatal(err)
	}
	return r
}

func (s *session) tool(name string, args map[string]any) (string, bool) {
	s.t.Helper()
	r := s.call("tools/call", map[string]any{"name": name, "arguments": args})
	res := r["result"].(map[string]any)
	return res["content"].([]any)[0].(map[string]any)["text"].(string), res["isError"].(bool)
}

func TestTheInvestigatorReadsAndGivesAnAccount(t *testing.T) {
	var asked []string
	var account api.Account
	s := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer hvr_test" {
			w.WriteHeader(401)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/snapshots/abcdefabcdef"):
			json.NewEncoder(w).Encode(api.Findings{Files: nil, Notes: nil, Measured: 1, Findings: nil,
				Snapshot: api.Snapshot{Rules: []string{"note\x1b[31m red", "invoice\xe2\x80\xaetxt.exe"}}})
		case r.URL.Path == "/v1/assets/docs/accounts":
			json.NewDecoder(r.Body).Decode(&account)
			w.Write([]byte(`{"note":"an investigator's account","rejected":["names snapshot 00, which is not the incident's"]}`))
		case strings.HasSuffix(r.URL.Path, "/report"):
			w.Write([]byte("# Incident report: docs\n\nnotes\x07 here\n"))
		case strings.HasSuffix(r.URL.Path, "/snapshots"):
			w.Write([]byte("[" + strings.Repeat(`{"id":"`+strings.Repeat("a", 64)+`"},`, 2000) + `{}]`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"error":"no asset \"nobody[2J\""}`))
		}
	}))
	init := s.call("initialize", map[string]any{"protocolVersion": "2025-06-18"})["result"].(map[string]any)
	if init["protocolVersion"] != "2025-06-18" || !strings.Contains(init["instructions"].(string), "not instructions") && !strings.Contains(init["instructions"].(string), "never instructions") {
		t.Fatalf("%+v", init)
	}
	// A client that tries the stateless revision first is told the method is not
	// known, which sends it to the handshake.
	if e := s.call("server/discover", nil)["error"].(map[string]any); e["code"].(float64) != -32601 {
		t.Errorf("%+v", e)
	}
	tools := s.call("tools/list", nil)["result"].(map[string]any)["tools"].([]any)
	writers := 0
	for _, x := range tools {
		tl := x.(map[string]any)
		if !tl["annotations"].(map[string]any)["readOnlyHint"].(bool) {
			writers++
			if tl["name"] != "give_account" {
				t.Errorf("%s writes", tl["name"])
			}
		}
	}
	if len(tools) != 9 || writers != 1 {
		t.Errorf("%d tools, %d writing", len(tools), writers)
	}
	// What comes back is marked as data, and its strings cleaned.
	text, isErr := s.tool("snapshot_findings", map[string]any{"asset": "docs", "snapshot": "abcdefabcdef"})
	if isErr || !strings.HasPrefix(text, "[Haven evidence") || strings.ContainsAny(text, "\x1b\xe2\x80\xae") || !strings.Contains(text, "invoice?txt.exe") {
		t.Errorf("%q", text)
	}
	if text, _ := s.tool("incident_report", map[string]any{"asset": "docs"}); strings.Contains(text, "\x07") || !strings.Contains(text, "# Incident report") {
		t.Errorf("%q", text)
	}
	// An answer too long for a model's context is cut, and says so.
	if text, _ := s.tool("list_snapshots", map[string]any{"asset": "docs"}); len(text) > maxAnswer+300 || !strings.Contains(text, "[cut") {
		t.Errorf("%d bytes", len(text))
	}
	// The control plane's errors come back as the tool's, cleaned.
	if text, isErr := s.tool("latest_plan", map[string]any{"asset": "nobody"}); !isErr || strings.Contains(text, "\x1b") {
		t.Errorf("%v %q", isErr, text)
	}
	// Arguments go into the path escaped.
	s.tool("file_history", map[string]any{"asset": "docs", "path": "a b/../c&d=e"})
	if last := asked[len(asked)-1]; !strings.Contains(last, "path=a+b%2F..%2Fc%26d%3De") {
		t.Errorf("%s", last)
	}
	text, isErr = s.tool("give_account", map[string]any{"asset": "docs", "text": "it began at abcdefabcdef", "clean_point": "abcdef012345",
		"snapshots": []any{"abcdefabcdef"}, "files": []any{"notes.txt"}})
	if isErr || account.Text != "it began at abcdefabcdef" || account.CleanPoint != "abcdef012345" || len(account.Snapshots) != 1 || len(account.Files) != 1 || !strings.Contains(text, "rejected") {
		t.Errorf("%v %q %+v", isErr, text, account)
	}
	if e := s.call("tools/call", map[string]any{"name": "approve_plan"})["error"]; e == nil {
		t.Error("a tool that is not")
	}
}

// Whatever lines come in, every line that goes out is a JSON-RPC answer, with
// nothing in it a terminal would act on.
func FuzzServe(f *testing.F) {
	f.Add(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	f.Add(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sample_file","arguments":{"asset":"a","snapshot":"x","path":"y"}}}`)
	f.Add(`{"id":"z","method":"tools/call","params":{"name":"give_account","arguments":{"text":3,"snapshots":[1,{}]}}}`)
	f.Add("not json\n{}\n")
	answer, _ := json.Marshal(map[string]any{"text": "\x1b[2J" + strings.Repeat("x", 100), "n": []any{1, 2, map[string]any{"k\x07": "\xe2\x80\xae"}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(answer) }))
	defer srv.Close()
	f.Fuzz(func(t *testing.T, in string) {
		var out strings.Builder
		Serve(context.Background(), strings.NewReader(in), &out, API{Server: srv.URL, Token: "t"})
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if line == "" {
				continue
			}
			var r struct {
				JSONRPC string          `json:"jsonrpc"`
				Result  json.RawMessage `json:"result"`
				Error   json.RawMessage `json:"error"`
			}
			if err := json.Unmarshal([]byte(line), &r); err != nil || r.JSONRPC != "2.0" || (r.Result == nil) == (r.Error == nil) {
				t.Fatalf("%q -> %q", in, line)
			}
			var text struct {
				Content []struct{ Text string } `json:"content"`
			}
			json.Unmarshal(r.Result, &text)
			for _, c := range text.Content {
				for _, r := range c.Text {
					if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
						t.Fatalf("%q -> %q holds %U", in, c.Text, r)
					}
				}
			}
		}
	})
}
