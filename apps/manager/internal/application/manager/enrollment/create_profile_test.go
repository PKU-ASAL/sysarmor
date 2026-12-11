package enrollment

import (
	"testing"
	"time"
)

func TestValidateCreateCommandAcceptsSupportedProfiles(t *testing.T) {
	for _, profile := range []string{"linux-systemd", "linux-container", "windows-etw"} {
		t.Run(profile, func(t *testing.T) {
			command := CreateEnrollmentCommand{
				TenantID: "default", AgentID: "test-agent",
				GatewayAddress: "172.30.249.2:39444", GatewayServerName: "10.240.2.1",
				Profile: profile, TTL: time.Minute,
			}
			if err := validateCreateCommand(command); err != nil {
				t.Fatalf("validateCreateCommand(%q): %v", profile, err)
			}
		})
	}
}

func TestValidateCreateCommandRejectsUnknownProfile(t *testing.T) {
	command := CreateEnrollmentCommand{
		TenantID: "default", AgentID: "test-agent",
		GatewayAddress: "172.30.249.2:39444", GatewayServerName: "10.240.2.1",
		Profile: "unknown-os", TTL: time.Minute,
	}
	if err := validateCreateCommand(command); err == nil {
		t.Fatal("expected an unsupported profile error")
	}
}
