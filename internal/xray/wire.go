package xray

import (
	"fmt"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"google.golang.org/protobuf/proto"
)

// The panel and the running core are upgraded independently. Normalize only
// freshly built HandlerService messages, never stored JSON or subscriptions.
func portableHandlerSettings(msg *serial.TypedMessage) error {
	if msg == nil {
		return nil
	}
	cfg, err := msg.GetInstance()
	if err != nil {
		return fmt.Errorf("decode handler settings: %w", err)
	}
	handler, ok := cfg.(interface{ GetStreamSettings() *internet.StreamConfig })
	if !ok {
		return fmt.Errorf("unexpected handler settings: %T", cfg)
	}
	if handler.GetStreamSettings() == nil {
		return nil
	}
	if err := portableStream(handler.GetStreamSettings()); err != nil {
		return err
	}
	msg.Value, err = proto.Marshal(cfg)
	return err
}

func portableStream(s *internet.StreamConfig) error {
	// 26.11.9 compares transport names literally. 26.12.22 normalizes these
	// two spellings before selecting a listener, dialer or settings block.
	switch s.ProtocolName {
	case "raw":
		s.ProtocolName = "tcp"
	case "xhttp":
		s.ProtocolName = "splithttp"
	}
	var settings []*internet.TransportConfig
	for _, transport := range s.TransportSettings {
		switch transport.ProtocolName {
		case "raw":
			// Both cores take the first matching block. The new one normalizes
			// tcp to raw but cannot decode the legacy protobuf type. Keep raw first;
			// the old one skips it and reads the identical payload with its old name.
			if transport.Settings.GetType() != "xray.transport.internet.raw.Config" {
				return fmt.Errorf("unexpected raw transport settings")
			}
			settings = append(settings, transport)
			transport = proto.CloneOf(transport)
			transport.ProtocolName = "tcp"
			transport.Settings.Type = "xray.transport.internet.tcp.Config"
		case "xhttp":
			transport.ProtocolName = "splithttp"
			var http splithttp.Config
			if err := proto.Unmarshal(transport.Settings.GetValue(), &http); err != nil {
				return fmt.Errorf("decode xhttp settings: %w", err)
			}
			if http.DownloadSettings != nil {
				if err := portableStream(http.DownloadSettings); err != nil {
					return err
				}
				data, err := proto.Marshal(&http)
				if err != nil {
					return err
				}
				transport.Settings.Value = data
			}
		}
		settings = append(settings, transport)
	}
	s.TransportSettings = settings
	return nil
}
