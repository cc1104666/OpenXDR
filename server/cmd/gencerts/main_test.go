package main

import "testing"

func TestCollectorName(t *testing.T) {
	for _, tc := range []struct{ arg, file, cn string }{
		{"prod-k8s05", "agent-prod-k8s05", "host:prod-k8s05"},
		{"sensor:gw01", "sensor-gw01", "sensor:gw01"},
	} {
		file, cn, err := collectorName(tc.arg)
		if err != nil || file != tc.file || cn != tc.cn {
			t.Fatalf("签发主体不符：%q, %q, %v", file, cn, err)
		}
	}
	for _, invalid := range []string{"sensor:", "../gw01", "sensor:../gw01"} {
		if _, _, err := collectorName(invalid); err == nil {
			t.Fatalf("应拒绝无效主机名：%q", invalid)
		}
	}
}
