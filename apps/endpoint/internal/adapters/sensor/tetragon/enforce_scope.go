package tetragon

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

// dockerScopeIDRegexp extracts the full docker container id from a cgroup v2
// path such as 0::/system.slice/docker-<id>.scope.
var dockerScopeIDRegexp = regexp.MustCompile(`docker-([0-9a-f]{64})\.scope`)

var shortIDRegexp = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// liveContainers maps a full docker container id to one live pid observed in
// /proc. All processes of a container share one PID namespace, so a single
// pid is enough to resolve the namespace inode.
func liveContainers() map[string]int {
	result := map[string]int{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cgroup"))
		if err != nil {
			continue
		}
		match := dockerScopeIDRegexp.FindStringSubmatch(string(data))
		if match == nil {
			continue
		}
		if _, seen := result[match[1]]; !seen {
			result[match[1]] = pid
		}
	}
	return result
}

// containerName reads the docker metadata name for a container id. The pool
// agent runs as root, so /var/lib/docker is readable.
func containerName(containerID string) string {
	data, err := os.ReadFile(filepath.Join("/var/lib/docker/containers", containerID, "config.v2.json"))
	if err != nil {
		return ""
	}
	var parsed struct {
		Name string `json:"Name"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return ""
	}
	return strings.TrimPrefix(parsed.Name, "/")
}

// parseCommandTarget decodes the response command target. The wire format is
// a JSON-encoded array of entity strings; a bare string is tolerated.
func parseCommandTarget(target string) []string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return nil
	}
	var entries []string
	if err := json.Unmarshal([]byte(trimmed), &entries); err == nil {
		return entries
	}
	// STAIR sends target as [{"type": "hostname", "value": "...", "role": "victim"}] —
	// an array of objects. The []string unmarshal fails on this, causing the whole
	// JSON string to be treated as a single entry (never matching any container).
	// Extract the identity value from each object instead.
	var objects []map[string]any
	if err := json.Unmarshal([]byte(trimmed), &objects); err == nil {
		var values []string
		for _, obj := range objects {
			for _, key := range []string{"value", "hostname", "host", "container_name", "container"} {
				if val, ok := obj[key].(string); ok && val != "" {
					values = append(values, val)
				}
			}
		}
		return values
	}
	return []string{trimmed}
}

// matchTargetEntries returns container ids referenced by target entries:
// full ids, short id prefixes, docker container names, or name prefixes.
// Unrelated entities (process:/…, file paths, correlation ids) are skipped.
func matchTargetEntries(entries []string, containers map[string]int) []string {
	if len(entries) == 0 || len(containers) == 0 {
		return nil
	}
	names := map[string]string{}
	for containerID := range containers {
		if name := containerName(containerID); name != "" {
			names[name] = containerID
		}
	}
	matched := map[string]bool{}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, ok := containers[entry]; ok {
			matched[entry] = true
			continue
		}
		if shortIDRegexp.MatchString(entry) {
			for containerID := range containers {
				if strings.HasPrefix(containerID, entry) {
					matched[containerID] = true
				}
			}
			continue
		}
		if containerID, ok := names[entry]; ok {
			matched[containerID] = true
			continue
		}
		for name, containerID := range names {
			if strings.HasPrefix(name, entry) {
				matched[containerID] = true
			}
		}
	}
	result := make([]string, 0, len(matched))
	for containerID := range matched {
		result = append(result, containerID)
	}
	sort.Strings(result)
	return result
}

// resolveEnforcementScope translates the response command target into PID
// namespace selectors — the only container scoping this Tetragon build
// accepts inside tracing policies. An empty result means the command does
// not identify a live container and enforcement must be rejected rather
// than silently applied host-wide.
func resolveEnforcementScope(target string) []contract.NamespaceSelector {
	containers := liveContainers()
	matched := matchTargetEntries(parseCommandTarget(target), containers)
	values := make([]string, 0, len(matched))
	for _, containerID := range matched {
		link, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(containers[containerID]), "ns", "pid"))
		if err != nil {
			continue
		}
		if inum, ok := namespaceInode(link); ok {
			values = append(values, inum)
		}
	}
	sort.Strings(values)
	if len(values) == 0 {
		return nil
	}
	return []contract.NamespaceSelector{{Namespace: "Pid", Values: values}}
}

// ResolveTargetContainer resolves a response command target (JSON array of
// entity strings, or a bare string) to a live docker container id. Exported
// for the script executor, which runs response scripts inside the targeted
// container; the enforcement policy path uses the same resolution for scope
// selectors.
func ResolveTargetContainer(target string) (string, bool) {
	matched := matchTargetEntries(parseCommandTarget(target), liveContainers())
	if len(matched) == 0 {
		return "", false
	}
	return matched[0], true
}

// ClearPoliciesForContainer removes the binary-prefix kill policies for
// the container: every script's /bin/sh wrapper matches them. Artifact
// tripwire policies survive — a script that never touches the attack
// files cannot trip them (R10: a blanket clear here silently disarmed
// containment and the attacker's shell outlived the kill policy).
func (b *Backend) ClearPoliciesForContainer(containerID string) {
	b.clearKillPolicies(containerID, false)
}

// ClearFilePoliciesForContainer removes artifact-tripwire policies as
// well, for scripts that read/write/delete attack files inside the
// container (they would trip the tripwire themselves).
func (b *Backend) ClearFilePoliciesForContainer(containerID string) {
	b.clearKillPolicies(containerID, true)
}

func (b *Backend) clearKillPolicies(containerID string, includeArtifact bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, b.Bundle.TetraPath, "tracingpolicy", "list").CombinedOutput()
	if err != nil {
		return
	}
	scoped := containerID
	if len(scoped) > 8 {
		scoped = scoped[:8]
	}
	// Every script's /bin/sh wrapper matches kill-prefix, so it always
	// goes; kill-artifact only fires on file touches, so it stays unless
	// this script itself touches files.
	prefixes := []string{"stair-enforce-kill-prefix-" + scoped + "-"}
	if includeArtifact {
		prefixes = append(prefixes, "stair-enforce-kill-artifact-"+scoped+"-")
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 11 {
			continue
		}
		for _, p := range prefixes {
			if strings.HasPrefix(fields[1], p) {
				_ = exec.CommandContext(ctx, b.Bundle.TetraPath, "tracingpolicy", "delete", fields[1]).Run()
				break
			}
		}
	}
}
