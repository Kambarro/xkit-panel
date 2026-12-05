package subscription

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

func TestJSONHelpersLogErrors(t *testing.T) {
	oldWriter, oldFlags := log.Writer(), log.Flags()
	var output bytes.Buffer
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(oldWriter); log.SetFlags(oldFlags) })

	var decoded map[string]any
	if err := jsonUnmarshal(`{broken`, &decoded); err == nil {
		t.Fatal("битый JSON принят")
	}
	if !strings.Contains(output.String(), "JSON unmarshal") {
		t.Fatalf("ошибка unmarshal проглочена: %q", output.String())
	}
	for name, marshal := range map[string]func(any) string{
		"marshal": jsonMarshal,
		"indent":  jsonMarshalIndent,
	} {
		output.Reset()
		if got := marshal(make(chan int)); got != "" {
			t.Errorf("%s: неподдерживаемое значение сериализовано: %q", name, got)
		}
		if !strings.Contains(output.String(), "JSON marshal") {
			t.Errorf("%s: ошибка проглочена: %q", name, output.String())
		}
	}
}
