package tetragon

import (
	"testing"

	sensorv1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/sensor/v1"
	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

func TestMatchesIntentEventAppliesCurrentNetworkSelectors(t *testing.T) {
	backend := &Backend{intent: contract.CollectionIntent{
		Behaviors: []string{"network.connect"},
		BehaviorFilters: []contract.CollectionBehaviorFilter{{
			Behavior:       "network.connect",
			BinaryPrefixes: []string{"/usr/bin/"},
			SocketFamilies: []string{"AF_INET"},
			SocketAddrs:    []string{"127.0.0.0/8"},
			SocketPorts:    []string{"45987"},
		}},
	}}
	event := &sensorv1.SensorEvent{
		Behavior: "network.connect",
		Proc:     &sensorv1.RawProcess{Binary: "/usr/bin/curl"},
		Object:   &sensorv1.RawObject{Dst: "127.0.0.1:45987"},
	}
	if !backend.matchesIntentEvent(event) {
		t.Fatal("matching event was rejected")
	}
	cases := []struct {
		name  string
		event *sensorv1.SensorEvent
	}{
		{
			name: "wrong binary",
			event: &sensorv1.SensorEvent{
				Behavior: "network.connect",
				Proc:     &sensorv1.RawProcess{Binary: "/opt/bin/curl"},
				Object:   &sensorv1.RawObject{Dst: "127.0.0.1:45987"},
			},
		},
		{
			name: "wrong address",
			event: &sensorv1.SensorEvent{
				Behavior: "network.connect",
				Proc:     &sensorv1.RawProcess{Binary: "/usr/bin/curl"},
				Object:   &sensorv1.RawObject{Dst: "192.0.2.1:45987"},
			},
		},
		{
			name: "wrong port",
			event: &sensorv1.SensorEvent{
				Behavior: "network.connect",
				Proc:     &sensorv1.RawProcess{Binary: "/usr/bin/curl"},
				Object:   &sensorv1.RawObject{Dst: "127.0.0.1:80"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if backend.matchesIntentEvent(tc.event) {
				t.Fatal("non-matching event was accepted")
			}
		})
	}
}

func TestMatchesIntentEventAppliesFileAndProcessSelectors(t *testing.T) {
	backend := &Backend{intent: contract.CollectionIntent{
		Behaviors: []string{"file.write", "process.exec"},
		BehaviorFilters: []contract.CollectionBehaviorFilter{
			{Behavior: "file.write", BinaryPrefixes: []string{"/usr/bin/"}, FilePrefixes: []string{"/tmp/task/"}},
			{Behavior: "process.exec", BinaryPrefixes: []string{"/usr/bin/"}},
		},
	}}
	if !backend.matchesIntentEvent(&sensorv1.SensorEvent{
		Behavior: "file.write",
		Proc:     &sensorv1.RawProcess{Binary: "/usr/bin/python3"},
		Object:   &sensorv1.RawObject{Path: "/tmp/task/result"},
	}) {
		t.Fatal("matching file event was rejected")
	}
	if backend.matchesIntentEvent(&sensorv1.SensorEvent{
		Behavior: "file.write",
		Proc:     &sensorv1.RawProcess{Binary: "/usr/bin/python3"},
		Object:   &sensorv1.RawObject{Path: "/etc/passwd"},
	}) {
		t.Fatal("file event outside the selected prefix was accepted")
	}
	if !backend.matchesIntentEvent(&sensorv1.SensorEvent{
		Behavior: "process.exec",
		Proc:     &sensorv1.RawProcess{Binary: "/usr/bin/curl"},
	}) {
		t.Fatal("matching process event was rejected")
	}
	if backend.matchesIntentEvent(&sensorv1.SensorEvent{
		Behavior: "process.exec",
		Proc:     &sensorv1.RawProcess{Binary: "/bin/curl"},
	}) {
		t.Fatal("process event outside the selected prefix was accepted")
	}
}
