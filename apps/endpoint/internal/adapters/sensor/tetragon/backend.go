package tetragon

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

type Backend struct {
	PolicyPath               string
	EventSource              string
	enforceIndex             map[string]string
	enforceLoad              sync.Mutex
	EventTransport           string
	ServerAddress            string
	Version                  string
	Bundle                   BundleConfig
	Restart                  ProcessRestartPolicy
	CgroupRate               string
	PprofAddress             string
	GopsAddress              string
	ProcessCacheSize         int
	DataCacheSize            int
	EventQueueSize           int
	RBQueueSize              string
	ScopeType                string
	ScopeSelector            string
	namespaceSelfContainerID string
	BTFPath                  string
	BPFFSPath                string
	RequireBTF               bool
	RequireBPFFS             bool

	mu                   sync.Mutex
	intent               contract.CollectionIntent
	intentChanged        chan struct{}
	policyLoaded         bool
	running              bool
	installed            bool
	eventsSeen           uint64
	eventsDropped        uint64
	parseErrors          uint64
	lastEventAt          time.Time
	lastError            string
	runtimePolicyApplied bool
	cleanupErr           error

	sensorSupervisor ProcessSupervisor
	eventSupervisor  ProcessSupervisor
}

type ProcessRestartPolicy struct {
	Enabled     bool
	MaxRestarts int
	Delay       time.Duration
}

func NewBackend(policyPath, eventSource, version string) *Backend {
	return NewBackendWithBundle(policyPath, eventSource, version, BundleConfig{})
}

func NewBackendWithBundle(policyPath, eventSource, version string, bundle BundleConfig) *Backend {
	if version == "" {
		version = "unknown"
	}
	return &Backend{PolicyPath: policyPath, EventSource: eventSource, Version: version, Bundle: bundle, intentChanged: make(chan struct{})}
}

func NewBackendWithOptions(policyPath, eventSource, version string, bundle BundleConfig, restart ProcessRestartPolicy) *Backend {
	backend := NewBackendWithBundle(policyPath, eventSource, version, bundle)
	backend.Restart = restart
	return backend
}

func (b *Backend) Apply(ctx context.Context, intent contract.CollectionIntent) (contract.ApplyResult, error) {
	if b.PolicyPath == "" {
		err := fmt.Errorf("tetragon policy path is required")
		b.setError(err)
		return contract.ApplyResult{}, err
	}
	normalized, err := intent.NormalizeScope()
	if err != nil {
		b.setError(err)
		return contract.ApplyResult{}, err
	}
	normalized, err = resolveNamespaceScope(normalized)
	if err != nil {
		b.setError(err)
		return contract.ApplyResult{}, err
	}
	if err := validateSupportedScope(normalized); err != nil {
		b.setError(err)
		return contract.ApplyResult{}, err
	}
	selfContainerID, err := resolveNamespaceSelfContainerID(normalized)
	if err != nil {
		b.setError(err)
		return contract.ApplyResult{}, err
	}
	if _, err := os.Stat(b.PolicyPath); err != nil {
		b.setError(err)
		return contract.ApplyResult{}, fmt.Errorf("verify tetragon policy: %w", err)
	}
	b.mu.Lock()
	b.namespaceSelfContainerID = selfContainerID
	loaded := b.policyLoaded
	oldIntent := b.intent
	oldRuntimePolicyApplied := b.runtimePolicyApplied
	b.mu.Unlock()
	if loaded && b.canLiveApply() {
		if err := b.liveApplyTracingPolicy(ctx, oldIntent, normalized, oldRuntimePolicyApplied); err != nil {
			b.setError(err)
			return contract.ApplyResult{}, err
		}
		b.mu.Lock()
		b.intent = normalized
		b.notifyIntentChangedLocked()
		b.policyLoaded = true
		b.runtimePolicyApplied = needsTracingPolicy(normalized)
		b.lastError = ""
		b.mu.Unlock()
		return contract.ApplyResult{State: contract.ApplyStateApplied}, nil
	}
	b.mu.Lock()
	b.intent = normalized
	b.notifyIntentChangedLocked()
	b.policyLoaded = false
	b.runtimePolicyApplied = false
	b.lastError = ""
	b.mu.Unlock()
	if b.Bundle.TetragonPath != "" {
		return contract.ApplyResult{State: contract.ApplyStateDeferred}, nil
	}
	return contract.ApplyResult{State: contract.ApplyStateApplied}, nil
}

func (b *Backend) intentSnapshot() (contract.CollectionIntent, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.intentChanged == nil {
		b.intentChanged = make(chan struct{})
	}
	return b.intent, b.intentChanged
}

func (b *Backend) notifyIntentChangedLocked() {
	if b.intentChanged != nil {
		close(b.intentChanged)
	}
	b.intentChanged = make(chan struct{})
}

func (b *Backend) canLiveApply() bool {
	if b.Bundle.TetraPath == "" || b.EventSource != "" {
		return false
	}
	return b.Bundle.TetragonPath == ""
}

func (b *Backend) prepareBundle() (BundleVerification, error) {
	if b.Bundle.InstallDir != "" {
		rootDir := filepath.Join(b.Bundle.InstallDir, "tetragon")
		currentDir := filepath.Join(rootDir, "current")
		if !dirExists(currentDir) {
			return BundleVerification{}, fmt.Errorf("tetragon bundle is not staged at %s", currentDir)
		}
		versionDir, err := filepath.EvalSymlinks(currentDir)
		if err != nil {
			return BundleVerification{}, fmt.Errorf("resolve staged tetragon bundle: %w", err)
		}
		rootDir, err = filepath.Abs(rootDir)
		if err != nil {
			return BundleVerification{}, fmt.Errorf("resolve tetragon install directory: %w", err)
		}
		versionDir, err = filepath.Abs(versionDir)
		if err != nil {
			return BundleVerification{}, fmt.Errorf("resolve tetragon version directory: %w", err)
		}
		if filepath.Dir(versionDir) != rootDir || filepath.Base(versionDir) == "current" {
			return BundleVerification{}, fmt.Errorf("staged tetragon bundle points outside install directory: %s", versionDir)
		}
		return VerifyBundle(BundleConfig{
			BundleDir:    versionDir,
			TetraPath:    filepath.Join(versionDir, "bin", "tetra"),
			TetragonPath: filepath.Join(versionDir, "bin", "tetragon"),
		})
	}
	return VerifyBundle(b.Bundle)
}

func (b *Backend) Enforce(ctx context.Context, cmd contract.EnforcementCmd) (contract.EnforcementAck, error) {
	if !supportedEnforceCapabilities[cmd.Capability] {
		return contract.UnsupportedAck(cmd, fmt.Sprintf("tetragon backend does not support capability: %s", cmd.Capability)), nil
	}
	policy, scopes, err := buildEnforcementPolicy(cmd.Capability, cmd.Args, cmd.ID, cmd.Target)
	if err != nil {
		return contract.UnsupportedAck(cmd, fmt.Sprintf("build enforcement policy: %v", err)), nil
	}
	dir := filepath.Dir(b.PolicyPath)
	if dir == "." || dir == "" {
		dir = os.TempDir()
	}
	policyName := enforcePolicyName(cmd.Capability, cmd.ID)
	registered := tracingPolicyName(policy, strings.TrimSuffix(policyName, ".yaml"))
	semantic := semanticFingerprint(cmd.Capability, cmd.Args, scopes)
	b.enforceLoad.Lock()
	existing, duplicate := b.lookupEnforcement(ctx, semantic)
	if !duplicate {
		path := filepath.Join(dir, policyName)
		if err := os.WriteFile(path, policy, 0o644); err != nil {
			b.enforceLoad.Unlock()
			return contract.EnforcementAck{ID: cmd.ID, Accepted: false, Message: fmt.Sprintf("write policy: %v", err)}, err
		}
		if err := b.applyTracingPolicy(ctx, path); err != nil {
			b.enforceLoad.Unlock()
			return contract.EnforcementAck{ID: cmd.ID, Accepted: false, Message: fmt.Sprintf("apply policy: %v", err)}, err
		}
		b.recordEnforcement(semantic, registered)
	}
	b.enforceLoad.Unlock()
	if duplicate {
		baseline, _ := b.readEnforcementCounter(ctx, existing)
		kills := b.observeEnforcementKills(ctx, existing, baseline)
		return contract.EnforcementAck{
			ID: cmd.ID, Accepted: true,
			Message: fmt.Sprintf("enforcement policy already active: %s; %s (observed_kills=%d, deduplicated)", existing, effectToken(kills), kills),
		}, nil
	}
	kills := b.observeEnforcementKills(ctx, registered, 0)
	return contract.EnforcementAck{
		ID: cmd.ID, Accepted: true,
		Message: fmt.Sprintf("enforcement policy applied: %s; %s (observed_kills=%d)", policyName, effectToken(kills), kills),
	}, nil
}

// semanticFingerprint hashes the command semantics in canonical form:
// capability, order-normalized args, and order-normalized scope values.
// JSON array order inside args (e.g. process_names) does not change the
// rendered match semantics, so two commands differing only in list order
// must share a fingerprint.
func semanticFingerprint(capability string, args json.RawMessage, scopes []contract.NamespaceSelector) string {
	var parsed interface{}
	if err := json.Unmarshal(args, &parsed); err != nil {
		parsed = string(args)
	}
	canonical := fmt.Sprintf("%s\x00%v\x00%v", capability, canonicalizeValue(parsed), canonicalScopes(scopes))
	return fmt.Sprintf("%x", sha256.Sum256([]byte(canonical)))
}

// canonicalizeValue sorts arrays recursively (rendered as sorted string
// lists) so argument order never affects the fingerprint. Objects keep
// their keys, which fmt marshals deterministically.
func canonicalizeValue(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, item := range t {
			out[k] = canonicalizeValue(item)
		}
		return out
	case []interface{}:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			parts = append(parts, fmt.Sprint(canonicalizeValue(item)))
		}
		sort.Strings(parts)
		return parts
	default:
		return v
	}
}

func canonicalScopes(scopes []contract.NamespaceSelector) []string {
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		values := append([]string(nil), scope.Values...)
		sort.Strings(values)
		out = append(out, scope.Namespace+"="+strings.Join(values, ","))
	}
	sort.Strings(out)
	return out
}

// lookupEnforcement resolves a semantic fingerprint to the registered
// tracing policy name. Stale entries (policy removed externally, e.g. by
// a cleanup script) are dropped so the command reloads fresh.
func (b *Backend) lookupEnforcement(ctx context.Context, semantic string) (string, bool) {
	b.mu.Lock()
	if b.enforceIndex == nil {
		b.enforceIndex = map[string]string{}
	}
	existing, ok := b.enforceIndex[semantic]
	b.mu.Unlock()
	if !ok {
		return "", false
	}
	if _, listed := b.readEnforcementCounter(ctx, existing); !listed {
		b.mu.Lock()
		delete(b.enforceIndex, semantic)
		b.mu.Unlock()
		return "", false
	}
	return existing, true
}

func (b *Backend) recordEnforcement(semantic, registered string) {
	b.mu.Lock()
	if b.enforceIndex == nil {
		b.enforceIndex = map[string]string{}
	}
	b.enforceIndex[semantic] = registered
	b.mu.Unlock()
}

// tracingPolicyName extracts the metadata name from the rendered policy.
// The YAML metadata name uses hyphenated prefixes (stair-enforce-kill-process)
// while the on-disk file name uses the underscore capability, so the list
// must be matched against the name Tetragon actually registered.
func tracingPolicyName(policy []byte, fallback string) string {
	for _, line := range strings.Split(string(policy), "\n") {
		fields := strings.SplitN(strings.TrimSpace(line), "name:", 2)
		if len(fields) == 2 {
			name := strings.Trim(fields[1], ` "`)
			if name != "" {
				return name
			}
		}
	}
	return fallback
}

// effectToken maps the observed kill count to the STAIR experience label
// syntax parsed by dispatcher._enrich_with_effect. Zero hits within the
// observation window mark the command ineffective even though the policy
// loaded: a semantic dud must not enter positive experience.
func effectToken(kills int) string {
	if kills > 0 {
		return "effect=effective"
	}
	return "effect=ineffective"
}

// observeEnforcementKills waits the enforcement observation window and
// reports how many times the policy fired above the baseline. Fresh loads
// pass baseline 0 (the Tetragon counter starts at zero); deduplicated
// commands pass the counter sampled before the window so the delta
// attributes only this window's hits.
func (b *Backend) observeEnforcementKills(ctx context.Context, policyName string, baseline int) int {
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(15 * time.Second):
		}
		counter, found := b.readEnforcementCounter(ctx, policyName)
		if !found {
			continue
		}
		if counter > baseline {
			return counter - baseline
		}
		return 0
	}
	return 0
}

// readEnforcementCounter reads the NENFORCE column for one policy from the
// tetra CLI table. The second return reports whether the policy is listed
// at all, which doubles as the existence check for dedup lookups.
func (b *Backend) readEnforcementCounter(ctx context.Context, policyName string) (int, bool) {
	cmd := exec.CommandContext(ctx, b.Bundle.TetraPath, "tracingpolicy", "list")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 11 || fields[1] != policyName {
			continue
		}
		if nenforce, err := strconv.Atoi(fields[len(fields)-2]); err == nil {
			return nenforce, true
		}
		return 0, true
	}
	return 0, false
}

func enforcePolicyName(capability, commandID string) string {
	short := commandID
	if len(short) > 8 {
		short = short[:8]
	}
	return fmt.Sprintf("stair-enforce-%s-%s.yaml", capability, short)
}
