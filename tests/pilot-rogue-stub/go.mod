// A test tool, not product code: the rogue appliance stub for the F-002 proof window.
// Its own module on purpose: `go build ./...` and `go test ./...` in pilot-connector never
// see it, and nothing here is packaged with the Windows agent. Standard library only.
module github.com/Kabdi-Kalboddine/swg-project/tests/pilot-rogue-stub

go 1.23
