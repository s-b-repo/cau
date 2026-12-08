package netscan

import "strings"

// androidDNSAddresses extracts IP nameservers from `getprop` output lines such as:
//
//	[net.dns1]: [8.8.8.8]
//	[net.dns2]: [1.1.1.1]
//	[dhcp.wlan0.dns1]: [192.168.1.1]
func androidDNSAddresses(propOutput string) []string {
	var addresses []string
	for line := range strings.Lines(propOutput) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "[") {
			continue
		}
		keyPart, valPart, found := strings.Cut(line, "]: [")
		if !found || !strings.HasSuffix(valPart, "]") {
			continue
		}
		key := strings.TrimPrefix(keyPart, "[")
		val := strings.TrimSpace(strings.TrimSuffix(valPart, "]"))
		if val == "" {
			continue
		}
		if strings.HasPrefix(key, "net.dns") || (strings.HasPrefix(key, "dhcp.") && strings.Contains(key, ".dns")) {
			addresses = append(addresses, val)
		}
	}
	return addresses
}
