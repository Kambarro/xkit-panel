package main

import (
	"os"
	"strings"
	"testing"
)

func TestTLSRenewalArguments(t *testing.T) {
	// Neither check-only nor an invalid confirmation may start normal services.
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	before, _, _ := strings.Cut(string(src), "flag.Parse()")
	if !strings.Contains(before, `case "--check-tls-renewal", "--repair-tls-renewal":`) {
		t.Fatal("no bounded renewal command before panel startup")
	}
	for _, args := range [][]string{{}, {"--check-tls-renewal", "extra"}, {"--repair-tls-renewal"}, {"--repair-tls-renewal", "lab.invalid"}, {"--repair-tls-renewal", "--confirm", "lab.invalid", "extra"}} {
		if tlsRenewalCLI(args) == nil {
			t.Fatalf("accepted unexpected arguments: %q", args)
		}
	}
}
