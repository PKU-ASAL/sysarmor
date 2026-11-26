package runtime

import "testing"

func TestCanonicalProcessBinaryName(t *testing.T) {
	tests := []struct{ name, input, want string }{
		{name: "Windows curl", input: `C:\Windows\System32\curl.exe`, want: "curl"},
		{name: "Windows mixed-case extension", input: `C:\Windows\System32\PowerShell.EXE`, want: "powershell"},
		{name: "Windows Java", input: `C:\Program Files\Java\bin\java.exe`, want: "java"},
		{name: "Linux basename", input: "/usr/bin/curl", want: "curl"},
		{name: "Linux dotted version", input: "/usr/bin/python3.11", want: "python3.11"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := canonicalProcessBinaryName(tt.input); got != tt.want {
				t.Fatalf("canonicalProcessBinaryName(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
