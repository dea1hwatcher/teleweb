//go:build windows

package main

import (
	"os"
	"testing"
)

func TestLocalProxyPointsAtOurPort(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"", false},
		{"127.0.0.1:8080", false}, // someone else's local proxy
		{"localhost:8080", false},
		{"127.0.0.1:17841", true},
		{"localhost:17841;socks=127.0.0.1:1080", true},
		{"127.0.0.1", false},
		{"192.168.1.10:17841", false},
	}
	for _, tc := range tests {
		if got := localProxyPointsAtOurPort(tc.value); got != tc.want {
			t.Errorf("localProxyPointsAtOurPort(%q) = %t, want %t", tc.value, got, tc.want)
		}
	}
}

func TestVerifyTGWSProcessPID(t *testing.T) {
	if err := verifyTGWSProcessPID(os.Getpid()); err != nil {
		t.Fatalf("expected own test executable PID to pass verification: %v", err)
	}
	if err := verifyTGWSProcessPID(99999999); err == nil {
		t.Fatal("expected invalid PID verification to fail cleanly")
	}
}

func TestLocalProxyPointsAtOurPort_MultiProtoPrefix(t *testing.T) {
	cases := []struct {
		server string
		want   bool
	}{
		{"http=127.0.0.1:8080;https=127.0.0.1:17841", true},
		{"socks=localhost:17841", true},
		{"https://127.0.0.1:17841", true},
		{"socks5://[::1]:17841", true},
		{"http=127.0.0.1:9090;https=127.0.0.1:8443", false},
	}
	for _, tc := range cases {
		if got := localProxyPointsAtOurPort(tc.server); got != tc.want {
			t.Errorf("localProxyPointsAtOurPort(%q) = %t, want %t", tc.server, got, tc.want)
		}
	}
}
