package netscan

import "testing"

func TestAndroidDNSAddresses(t *testing.T) {
	raw := `[ro.build.version.release]: [15]
[net.dns1]: [8.8.8.8]
[net.dns2]: [2001:4860:4860::8888]
[net.dns3]: []
[dhcp.wlan0.dns1]: [192.168.1.1]
[net.hostname]: [pixel]
`
	got := androidDNSAddresses(raw)
	src := readNativeDNS("android-properties", got, false, nil)
	if src.Status != dnsComplete || len(src.Nameservers) != 3 {
		t.Fatalf("unexpected Android DNS posture: %+v", src)
	}
	if src.Nameservers[0] != "8.8.8.8" || src.Nameservers[1] != "2001:4860:4860::8888" || src.Nameservers[2] != "192.168.1.1" {
		t.Errorf("unexpected nameservers: %v", src.Nameservers)
	}
}
