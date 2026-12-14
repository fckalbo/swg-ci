package answers

// ExampleAfterDiskEnrol is answers.Example with disk_encryption_acknowledged after a completed enrolment.
// Pair with diskencrypt.SaveState (setup_done + finalize step) in tests — not a live host default.
func ExampleAfterDiskEnrol() File {
	f := Example()
	f.Storage.DiskEncAck = true
	return f
}
