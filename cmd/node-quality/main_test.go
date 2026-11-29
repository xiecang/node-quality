package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	nq "github.com/xiecang/node-quality/v2"
	"github.com/xiecang/node-quality/v2/probe"
)

func captureRunStdout(t *testing.T, args []string) ([]byte, error) {
	t.Helper()
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	var readErr error
	done := make(chan struct{})
	go func() {
		raw, readErr = io.ReadAll(r)
		close(done)
	}()
	os.Stdout = w
	runErr := run(args)
	_ = w.Close()
	os.Stdout = oldStdout
	<-done
	if readErr != nil {
		t.Fatal(readErr)
	}
	return raw, runErr
}

func TestCLIEvaluateEmitsSingleValidJSONDocumentAcrossBatches(t *testing.T) {
	probeSrv := httptest.NewServer(probe.Handler(probe.Options{FrameInterval: 10}))
	defer probeSrv.Close()

	var yamlSrc strings.Builder
	yamlSrc.WriteString("proxies:\n")
	for i := 0; i < 205; i++ {
		fmt.Fprintf(&yamlSrc, "- {name: d%d, type: direct, udp: %t, tfo: %t, x-seq: %d}\n", i, i%2 == 0, i%3 == 0, i)
	}
	srcFile := t.TempDir() + "/nodes.yaml"
	if err := os.WriteFile(srcFile, []byte(yamlSrc.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	raw, runErr := captureRunStdout(t, []string{"node-quality", "evaluate", "-source", srcFile, "-probe-url", probeSrv.URL, "-profile", "availability"})
	if runErr != nil {
		t.Fatalf("CLI evaluate failed: %v", runErr)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var doc struct {
		SchemaVersion int         `json:"schema_version"`
		Reports       []nq.Report `json:"reports"`
	}
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("expected single valid JSON document, got decode err=%v raw=%s", err, raw)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		t.Fatalf("CLI emitted trailing multi-object JSON on stdout: %v", err)
	}
	if doc.SchemaVersion != 2 || len(doc.Reports) != 205 {
		t.Fatalf("unexpected CLI output: schema=%d len=%d", doc.SchemaVersion, len(doc.Reports))
	}

	// Verify -jsonl streams one report per line across batches.
	jsonlRaw, runErr := captureRunStdout(t, []string{"node-quality", "evaluate", "-source", srcFile, "-probe-url", probeSrv.URL, "-profile", "availability", "-jsonl"})
	if runErr != nil {
		t.Fatalf("CLI evaluate -jsonl failed: %v", runErr)
	}
	scanner := bufio.NewScanner(bytes.NewReader(jsonlRaw))
	lines := 0
	for scanner.Scan() {
		var r nq.Report
		if err := json.Unmarshal(scanner.Bytes(), &r); err != nil {
			t.Fatalf("invalid jsonl line %d: %v", lines, err)
		}
		lines++
	}
	if lines != 205 {
		t.Fatalf("expected 205 jsonl reports, got %d", lines)
	}
}

func TestCLIConvertSecurityPolicyAndServicesFlag(t *testing.T) {
	yamlSrc := `proxies:
- {name: plain-http, type: http, server: 1.1.1.1, port: 8080}
- {name: vless-tls-insecure, type: vless, server: 1.1.1.2, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, skip-cert-verify: true}
`
	srcFile := t.TempDir() + "/sec.yaml"
	if err := os.WriteFile(srcFile, []byte(yamlSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default (-security none) keeps both nodes.
	rawNone, err := captureRunStdout(t, []string{"node-quality", "convert", "-source", srcFile})
	if err != nil {
		t.Fatalf("convert none failed: %v", err)
	}
	if !strings.Contains(string(rawNone), "plain-http") || !strings.Contains(string(rawNone), "skip-cert-verify: true") {
		t.Fatalf("unexpected none output: %s", rawNone)
	}

	// -security tls keeps plaintext HTTP but strips skip-cert-verify bypass.
	rawTLS, err := captureRunStdout(t, []string{"node-quality", "convert", "-source", srcFile, "-security", "tls"})
	if err != nil {
		t.Fatalf("convert tls failed: %v", err)
	}
	if !strings.Contains(string(rawTLS), "plain-http") || strings.Contains(string(rawTLS), "skip-cert-verify: true") {
		t.Fatalf("unexpected tls output: %s", rawTLS)
	}

	// -security strict drops plaintext HTTP and enforces strict TLS.
	rawStrict, err := captureRunStdout(t, []string{"node-quality", "convert", "-source", srcFile, "-security", "strict"})
	if err != nil {
		t.Fatalf("convert strict failed: %v", err)
	}
	if strings.Contains(string(rawStrict), "plain-http") || !strings.Contains(string(rawStrict), "vless-tls-insecure") || strings.Contains(string(rawStrict), "skip-cert-verify: true") {
		t.Fatalf("unexpected strict output: %s", rawStrict)
	}

	// Verify -services parser accepts preset names, kinds, and 'all'.
	checks, err := parseServiceChecksFlag("OpenAI,netflix,disney-plus", "services")
	if err != nil || len(checks) != 3 || checks["OpenAI"].Kind != "openai-web" || checks["Netflix"].Kind != "netflix" || checks["Disney+"].Kind != "disney-plus" {
		t.Fatalf("unexpected parsed services: %+v err=%v", checks, err)
	}
	allChecks, err := parseServiceChecksFlag("", "services")
	if err != nil || len(allChecks) != len(nq.BuiltinUnlockChecks()) {
		t.Fatalf("expected all builtin checks for empty services flag, got %d err=%v", len(allChecks), err)
	}

	// Verify subcommand help and isolated flags reject unrelated flags.
	if _, err := captureRunStdout(t, []string{"node-quality", "-h"}); err != nil {
		t.Fatalf("top help failed: %v", err)
	}
	if err := run([]string{"node-quality", "convert", "-probe-url", "https://example.com"}); err == nil {
		t.Fatal("expected convert to reject evaluate-only -probe-url flag")
	}
	_ = http.StatusOK
}

func TestCLIConvertBase64OutputHideUAAndTolerate(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.UserAgent()
		fmt.Fprint(w, "proxies:\n"+
			"- {name: hk-relay, type: ss, cipher: aes-128-gcm, password: secret, server: 1.1.1.1, port: 443}\n"+
			"- {name: jp-exit, type: ss, cipher: aes-128-gcm, password: secret, server: 1.1.1.2, port: 443, dialer-proxy: hk-relay}\n"+
			"- {name: bad-entry, type: unknownproto, server: 1.1.1.3, port: 443}\n")
	}))
	defer srv.Close()

	// Strict mode rejects bad-entry even with custom UA.
	if _, err := captureRunStdout(t, []string{"node-quality", "convert", "-source", srv.URL, "-ua", "MyClient/1.0"}); err == nil {
		t.Fatal("expected strict convert to reject unsupported entry")
	}
	if !strings.Contains(gotUA, "MyClient/1.0") {
		t.Fatalf("expected custom UA forwarded, got %q", gotUA)
	}

	// -tolerate skips bad-entry, -hide marks hk-relay hidden:true, -o writes output file.
	outFile := t.TempDir() + "/out.yaml"
	if _, err := captureRunStdout(t, []string{
		"node-quality", "convert",
		"-source", srv.URL,
		"-tolerate",
		"-hide", `has("relay")`,
		"-o", outFile,
	}); err != nil {
		t.Fatalf("tolerate convert failed: %v", err)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "hk-relay") || !strings.Contains(text, "hidden: true") || !strings.Contains(text, "jp-exit") || strings.Contains(text, "bad-entry") {
		t.Fatalf("unexpected tolerate/hide output:\n%s", text)
	}

	// -format base64 exports Base64-encoded URI list for standalone nodes.
	b64Out, err := captureRunStdout(t, []string{
		"node-quality", "convert",
		"-source", srv.URL,
		"-tolerate",
		"-filter", `not relay`,
		"-format", "base64",
	})
	if err != nil {
		t.Fatalf("base64 convert failed: %v", err)
	}
	if len(bytes.TrimSpace(b64Out)) == 0 || strings.Contains(string(b64Out), "ss://") {
		t.Fatalf("expected base64-encoded URI output, got %q", string(b64Out))
	}
}
