package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type ruleMatchLine struct {
	RuleID int     `json:"rule_id"`
	Msg    string  `json:"msg"`
	Data   *string `json:"data"`
}

func loggedMatches(t *testing.T, directives, uri string, mode, limit int) (string, []ruleMatchLine) {
	t.Helper()
	var out bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = previous }()

	handle, _, err := createWAF(directives, "", "", 4096, 4096, 4096, true, mode, limit, false)
	if err != nil {
		t.Fatal(err)
	}
	defer destroyWAF(handle)
	inst, err := getWAF(handle)
	if err != nil {
		t.Fatal(err)
	}
	tx := inst.waf.NewTransactionWithID("rule-match-log")
	tx.ProcessConnection("192.0.2.1", 40000, "192.0.2.2", 80)
	tx.ProcessURI(uri, "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.com")
	tx.AddRequestHeader("User-Agent", "canary-agent")
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}

	var lines []ruleMatchLine
	for _, raw := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if !strings.Contains(raw, "WAF rule matched") {
			continue
		}
		var line ruleMatchLine
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		lines = append(lines, line)
	}
	return out.String(), lines
}

// The Rust engine's rule_match_log tests expect the same messages.
func TestRuleMatchLogKeepsMessageMacrosUnexpanded(t *testing.T) {
	for _, tc := range []struct{ name, rule, want string }{
		{"value", `SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Found %{MATCHED_VAR} in %{MATCHED_VAR_NAME}'"`, "Found %{MATCHED_VAR} in %{MATCHED_VAR_NAME}"},
		{"header", `SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Agent %{REQUEST_HEADERS.User-Agent}'"`, "Agent %{REQUEST_HEADERS.User-Agent}"},
		{"variable set from the request", `SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Seen %{TX.seen}',setvar:'tx.seen=%{MATCHED_VAR}'"`, "Seen %{TX.seen}"},
		{"no macro", `SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Attack, detected',logdata:'%{MATCHED_VAR}'"`, "Attack, detected"},
		{"escaped quotes", `SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'The \'UP\' prefix, a \"magic\" %{MATCHED_VAR}'"`, `The 'UP' prefix, a "magic" %{MATCHED_VAR}`},
		{"unquoted", `SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:%{MATCHED_VAR},logdata:'x'"`, "%{MATCHED_VAR}"},
		{"no message", `SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,logdata:'%{MATCHED_VAR}'"`, ""},
		{"operator that looks like a message", `SecRule ARGS "!@streq msg:'wrong'" "id:1,phase:1,pass,log,msg:'right %{MATCHED_VAR}'"`, "right %{MATCHED_VAR}"},
		{"SecAction", `SecAction "id:1,phase:1,pass,log,msg:'Query %{QUERY_STRING}'"`, "Query %{QUERY_STRING}"},
		{"chain starter", "SecRule ARGS \"@rx canary\" \"id:1,phase:1,pass,log,msg:'Starter %{MATCHED_VAR}',chain\"\nSecRule ARGS \"@rx canary\" \"msg:'Link %{MATCHED_VAR}'\"", "Starter %{MATCHED_VAR}"},
		{"chain link", "SecRule ARGS \"@rx canary\" \"id:1,phase:1,pass,log,chain\"\nSecRule ARGS \"@rx canary\" \"msg:'Link %{MATCHED_VAR}'\"", "Link %{MATCHED_VAR}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []int{matchedDataNone, matchedDataHash, matchedDataTruncate} {
				out, lines := loggedMatches(t, "SecRuleEngine On\n"+tc.rule, "/?q=canary+hunter2", mode, 128)
				if len(lines) != 1 || lines[0].RuleID != 1 || lines[0].Msg != tc.want {
					t.Errorf("mode %d: got %+v, want msg %q", mode, lines, tc.want)
				}
				if mode != matchedDataTruncate && strings.Contains(out, "canary") {
					t.Errorf("mode %d logs request content: %s", mode, out)
				}
			}
		})
	}
}

// CRS 921180 puts the parameter's name into its message.
func TestRuleMatchLogOfCRSOmitsParameterName(t *testing.T) {
	out, lines := loggedMatches(t, `Include @coraza.conf-recommended
Include @crs-setup.conf.example
SecAction "id:9001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=3,setvar:tx.detection_paranoia_level=3"
Include @owasp_crs/*.conf
SecRuleEngine On`, "/?canary%20hunter2=1&canary%20hunter2=2", matchedDataNone, 128)
	if strings.Contains(out, "canary") {
		t.Errorf("logs request content: %s", out)
	}
	for _, line := range lines {
		if line.RuleID == 921180 {
			if line.Msg != "HTTP Parameter Pollution (%{MATCHED_VAR_NAME})" {
				t.Errorf("msg = %q", line.Msg)
			}
			return
		}
	}
	t.Errorf("921180 did not match: %s", out)
}
