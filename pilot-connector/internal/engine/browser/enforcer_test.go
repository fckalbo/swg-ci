package browser

import (
	"io"
	"testing"
)

func TestRegistryValuesPresentIgnoresEOF(t *testing.T) {
	if !registryValuesPresent([]string{"DnsOverHttpsMode"}, io.EOF) {
		t.Fatal("one HKLM value plus EOF from ReadValueNames(n) must count as present")
	}
	if registryValuesPresent(nil, io.EOF) {
		t.Fatal("empty hive is not present")
	}
	if !registryValuesPresent([]string{"ProxySettings", "DnsOverHttpsMode"}, nil) {
		t.Fatal("names without error must count")
	}
}
