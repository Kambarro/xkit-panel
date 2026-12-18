package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestControlReply(t *testing.T) {
	var b bytes.Buffer
	nonce := strings.Repeat("a", 32)
	if err := writeReply(&b, nonce, 0); err != nil || b.String() != "HTTP/1.1 204 No Content\r\nX-Probe: "+nonce+"\r\nConnection: close\r\n\r\n" {
		t.Fatal(b.String(), err)
	}
}
