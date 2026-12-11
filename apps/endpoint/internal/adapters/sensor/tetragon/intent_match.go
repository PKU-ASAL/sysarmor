package tetragon

import (
	"net"
	"strconv"
	"strings"

	domainevent "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/event"
	sensorv1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/sensor/v1"
)

// matchesIntentEvent applies the latest Manager-provided intent after Tetragon
// decoding. GetEvents is a long-lived stream, so its initial allow-list cannot
// be relied on to enforce selectors changed by a later policy rollout.
func (b *Backend) matchesIntentEvent(event *sensorv1.SensorEvent) bool {
	if event == nil {
		return false
	}
	b.mu.Lock()
	intent := b.intent
	b.mu.Unlock()

	behavior := domainevent.NormalizeBehavior(event.GetBehavior())
	if len(intent.Behaviors) > 0 && !intentHasBehavior(intent, behavior) {
		return false
	}
	filter := behaviorFilter(intent, behavior)
	binary := event.GetProc().GetBinary()
	if len(filter.BinaryPrefixes) > 0 && !matchesAnyPrefix(binary, filter.BinaryPrefixes) {
		return false
	}

	switch behavior {
	case domainevent.BehaviorNetworkConnect:
		if len(filter.SocketFamilies) == 0 && len(filter.SocketAddrs) == 0 && len(filter.SocketPorts) == 0 {
			return true
		}
		host, port, ok := splitSocketEndpoint(event.GetObject().GetDst())
		if !ok {
			return false
		}
		ip := net.ParseIP(host)
		if len(filter.SocketFamilies) > 0 && !matchesSocketFamily(ip, filter.SocketFamilies) {
			return false
		}
		if len(filter.SocketAddrs) > 0 && !matchesSocketAddress(host, ip, filter.SocketAddrs) {
			return false
		}
		if len(filter.SocketPorts) > 0 && !matchesSocketPort(port, filter.SocketPorts) {
			return false
		}
	case domainevent.BehaviorFileOpen, domainevent.BehaviorFileRead, domainevent.BehaviorFileWrite, domainevent.BehaviorFileChmod:
		if len(filter.FilePrefixes) > 0 && !matchesAnyPrefix(event.GetObject().GetPath(), filter.FilePrefixes) {
			return false
		}
	}
	return true
}

func matchesAnyPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix = strings.TrimSpace(prefix); prefix != "" && strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func splitSocketEndpoint(value string) (string, uint16, bool) {
	host, rawPort, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil {
		return "", 0, false
	}
	return strings.Trim(host, "[]"), uint16(port), true
}

func matchesSocketFamily(ip net.IP, families []string) bool {
	if ip == nil {
		return false
	}
	family := "AF_INET6"
	if ip.To4() != nil {
		family = "AF_INET"
	}
	for _, candidate := range families {
		if strings.EqualFold(strings.TrimSpace(candidate), family) {
			return true
		}
	}
	return false
}

func matchesSocketAddress(host string, ip net.IP, addresses []string) bool {
	for _, candidate := range addresses {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(candidate); err == nil && ip != nil && network.Contains(ip) {
			return true
		}
		if expected := net.ParseIP(candidate); expected != nil && ip != nil && expected.Equal(ip) {
			return true
		}
		if strings.EqualFold(host, candidate) {
			return true
		}
	}
	return false
}

func matchesSocketPort(port uint16, candidates []string) bool {
	for _, candidate := range candidates {
		if parsed, err := strconv.ParseUint(strings.TrimSpace(candidate), 10, 16); err == nil && uint16(parsed) == port {
			return true
		}
	}
	return false
}
