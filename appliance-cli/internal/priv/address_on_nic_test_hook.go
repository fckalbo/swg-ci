package priv

// testAddressOnInterface replaces addressOnInterface under tests only (W3-N-r2).
var testAddressOnInterface func(nic, ip string) bool

// SetAddressOnInterfaceForTest injects a fake NIC lookup for unit tests.
func SetAddressOnInterfaceForTest(fn func(nic, ip string) bool) {
	testAddressOnInterface = fn
}

// ClearAddressOnInterfaceForTest restores the real lookup.
func ClearAddressOnInterfaceForTest() {
	testAddressOnInterface = nil
}

// AddressOnInterface reports whether ip is configured on nic (test-hookable).
func AddressOnInterface(nic, ip string) bool {
	if testAddressOnInterface != nil {
		return testAddressOnInterface(nic, ip)
	}
	return addressOnInterface(nic, ip)
}
