package runtime

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	agentcontent "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/content"
	detectionruntime "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/detection/runtime"
	domainevent "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/event"
)

// TestRulepackV3Semantics loads the signed v3 content from deploy/content-v3,
// compiles it through the real CEP pipeline, and evaluates the terminal-seed
// semantics: web_runtime v3 must fire only on shells whose parent is a web
// runtime (RCE), payload_dropped v3 must fire on real drops but not session
// churn, and both retired project rules must be gone.
func TestRulepackV3Semantics(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "deploy", "content-v3")
	keyPath := filepath.Join(root, "deploy", "security", "agent-plane-mtls", "runtime", "content-signing-key.pem")
	if _, err := os.Stat(keyPath); err != nil {
		t.Skipf("content signing key is generated locally and not tracked: %v", err)
	}

	store, err := agentcontent.OpenLayered(agentcontent.Options{
		DefaultDir: dir,
		Dir:        "",
		TrustedKeys: map[string]ed25519.PublicKey{
			"stair-integration": publicKey(t, keyPath),
		},
	})
	if err != nil {
		t.Fatalf("load content store: %v", err)
	}
	snapshot := detectionContentSnapshotFromContent(store.Snapshot())
	if len(snapshot.Rules) != 8 {
		t.Fatalf("rules = %d, want 8 (two project rules retired)", len(snapshot.Rules))
	}
	for _, rule := range snapshot.Rules {
		if rule.RuleID == "fresh_process_network_activity" || rule.RuleID == "script_file_drop" {
			t.Fatalf("retired rule %s still present", rule.RuleID)
		}
	}

	program, report := detectionruntime.Compile(detectionruntime.ProgramInput{
		Rules:   snapshot.Rules,
		Content: snapshot,
	})
	if report.Status != "applied" {
		t.Fatalf("compile status = %q, details = %v", report.Status, report.Details)
	}
	state := detectionruntime.NewState(program, detectionruntime.EngineLimits{})

	cases := []struct {
		name     string
		event    domainevent.Event
		wantRule string
	}{
		{"RCE shell under apache worker fires web_runtime", execEvent("/bin/sh", "/usr/sbin/apache2"), "web_runtime_spawns_shell"},
		{"RCE shell under php-fpm worker fires web_runtime", execEvent("/bin/sh", "/usr/sbin/php-fpm"), "web_runtime_spawns_shell"},
		{"cron shell under crond does not fire", execEvent("/bin/sh", "/usr/sbin/crond"), ""},
		{"docker-exec shell under shim does not fire", execEvent("/bin/sh", "/usr/bin/containerd-shim-runc-v2"), ""},
		{"webshell drop fires payload_dropped", writeEvent("/bin/sh", "/tmp/smoke-attack.php"), "payload_dropped"},
		{"dev-shm chmod fires payload_dropped", chmodEvent("/bin/chmod", "/dev/shm/payload.sh"), "payload_dropped"},
		{"session churn write does not fire", writeEvent("/usr/sbin/apache2", "/tmp/sess_355b79bc707a2d53ce028d1cac7ce7ce"), ""},
		{"webroot write does not fire", writeEvent("/usr/sbin/apache2", "/var/www/runtime/log/today.log"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signals := state.Process(tc.event)
			var matched []string
			for _, sig := range signals {
				matched = append(matched, sig.RuleID)
			}
			if tc.wantRule == "" {
				if len(matched) != 0 {
					t.Fatalf("unexpected signals: %v", matched)
				}
				return
			}
			found := false
			for _, id := range matched {
				if id == tc.wantRule {
					found = true
				}
			}
			if !found {
				t.Fatalf("want rule %q fired, got %v", tc.wantRule, matched)
			}
		})
	}
}

func execEvent(binary, parentBinary string) domainevent.Event {
	return domainevent.Event{
		ID: "evt-exec", SubjectPresent: true, Behavior: "process.exec",
		Subject:        domainevent.Process{StableID: "proc-child", Binary: binary, PID: 4242},
		ParentStableID: "proc-parent", ParentBinary: parentBinary,
		LineageID: "lineage-1",
	}
}

func writeEvent(binary, path string) domainevent.Event {
	return domainevent.Event{
		ID: "evt-write", SubjectPresent: true, Behavior: "file.write",
		Subject:   domainevent.Process{StableID: "proc-w", Binary: binary, PID: 4243},
		Object:    domainevent.Object{Kind: "file", FilePath: path},
		LineageID: "lineage-2",
	}
}

func chmodEvent(binary, path string) domainevent.Event {
	ev := writeEvent(binary, path)
	ev.Behavior = "file.chmod"
	return ev
}

func publicKey(t *testing.T, path string) ed25519.PublicKey {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read signing key: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("decode signing key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse signing key: %v", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("signing key is not ed25519")
	}
	return priv.Public().(ed25519.PublicKey)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "deploy", "content-v3")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Fatalf("repo root not found (deploy/content-v3 missing)")
	return ""
}
