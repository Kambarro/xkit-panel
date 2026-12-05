package subscription

import (
	"encoding/json"
	"log"
)

func jsonUnmarshal(s string, v any) error {
	if err := json.Unmarshal([]byte(s), v); err != nil {
		log.Printf("JSON unmarshal: %v", err)
		return err
	}
	return nil
}

func jsonMarshal(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		log.Printf("JSON marshal: %v", err)
	}
	return string(data)
}

func jsonMarshalIndent(v any) string {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Printf("JSON marshal indent: %v", err)
	}
	return string(data)
}
