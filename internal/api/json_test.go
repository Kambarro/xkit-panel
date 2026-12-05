package api

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

func TestJSONHelpersReturnAndLogErrors(t *testing.T) {
	oldWriter, oldFlags := log.Writer(), log.Flags()
	var output bytes.Buffer
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(oldWriter); log.SetFlags(oldFlags) })

	var decoded map[string]any
	if err := unmarshalJSONLogged([]byte(`{broken`), &decoded); err == nil {
		t.Fatal("битый JSON принят")
	}
	if !strings.Contains(output.String(), "JSON unmarshal") || !strings.Contains(output.String(), "invalid character") {
		t.Fatalf("причина unmarshal не залогирована: %q", output.String())
	}

	for name, marshal := range map[string]func(any) []byte{
		"marshal": marshalJSONLogged,
		"indent":  marshalJSONIndentLogged,
	} {
		output.Reset()
		if got := marshal(make(chan int)); got != nil {
			t.Errorf("%s: неподдерживаемое значение сериализовано: %q", name, got)
		}
		if !strings.Contains(output.String(), "JSON marshal") || !strings.Contains(output.String(), "unsupported type") {
			t.Errorf("%s: причина marshal не залогирована: %q", name, output.String())
		}
	}
}
