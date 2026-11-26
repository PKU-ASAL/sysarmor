package content

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsManagedContentExtendsEnabledCEPRuleSet(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", "..", "..", ".."))
	inputs := []string{
		filepath.Join(root, "release", "endpoint", "content", "rulepack-cep-endpoint.json"),
		filepath.Join(root, "integrations", "windows-managed", "content", "context-web-runtime-binaries-windows.json"),
		filepath.Join(root, "integrations", "windows-managed", "content", "context-shell-binaries-windows.json"),
		filepath.Join(root, "integrations", "windows-managed", "content", "rulepack-cep-endpoint-windows.json"),
	}
	store := NewStore()
	for _, path := range inputs {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read content input %s: %v", path, err)
		}
		if _, err := store.Apply(string(raw), true, false); err != nil {
			t.Fatalf("apply content input %s: %v", path, err)
		}
	}

	snapshot := store.Snapshot()
	web, ok := snapshot.ContextSets["ctx:web-runtime-binaries-windows"]
	if !ok || !contains(web.Values, "java") {
		t.Fatalf("Windows web runtime context = %+v, want java", web)
	}
	shell, ok := snapshot.ContextSets["ctx:shell-binaries-windows"]
	if !ok || !contains(shell.Values, "cmd") {
		t.Fatalf("Windows shell context = %+v, want cmd", shell)
	}
	foundDefault, foundWindows := false, false
	for _, rule := range snapshot.Rules {
		switch rule.RuleID {
		case "web_runtime_spawns_shell":
			foundDefault = rule.RuleSetRef == "ruleset:cep-endpoint"
		case "windows_web_runtime_spawns_shell":
			foundWindows = rule.RuleSetRef == "ruleset:cep-endpoint" && len(rule.ContextRefs) == 2
		}
	}
	if !foundDefault || !foundWindows {
		t.Fatalf("CEP ruleset not extended: default=%t windows=%t", foundDefault, foundWindows)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
