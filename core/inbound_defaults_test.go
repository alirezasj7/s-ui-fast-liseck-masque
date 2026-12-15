package core

import (
	"context"
	"fmt"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestMASQUEInboundDefaults(t *testing.T) {
	certPath, keyPath := writeTestCert(t)
	for _, version := range []int{2, 3} {
		t.Run(fmt.Sprint("H", version), func(t *testing.T) {
			raw := fmt.Appendf(nil, `{"inbounds":[{"type":"masque","tag":"masque",
				"listen":"127.0.0.1","listen_port":443,"http_version":%d,
				"tls":{"enabled":true,"certificate_path":%q,"key_path":%q}}]}`,
				version, certPath, keyPath)
			ctx := Context(context.Background(), InboundRegistry(), OutboundRegistry(),
				EndpointRegistry(), DNSTransportRegistry(), ServiceRegistry(), CertificateProviderRegistry())
			var options option.Options
			if err := options.UnmarshalJSONContext(ctx, raw); err != nil {
				t.Fatal(err)
			}
			instance, err := NewBox(Options{Context: ctx, Options: options})
			if version != 2 {
				if err == nil {
					instance.Close()
					t.Fatal("unexpected transport accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
		})
	}
}
