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
				"listen":"127.0.0.1","listen_port":443,"http_version":%d,"udp_padding_1510":%t,
				"tls":{"enabled":true,"certificate_path":%q,"key_path":%q}}]}`,
				version, version == 3, certPath, keyPath)
			ctx := Context(context.Background(), InboundRegistry(), OutboundRegistry(),
				EndpointRegistry(), DNSTransportRegistry(), ServiceRegistry(), CertificateProviderRegistry())
			var options option.Options
			if err := options.UnmarshalJSONContext(ctx, raw); err != nil {
				t.Fatal(err)
			}
			instance, err := NewBox(Options{Context: ctx, Options: options})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
		})
	}
}
