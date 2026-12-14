package stackenv

import "testing"

// installStackDotenvForTest writes gen as the stack .env at envFile and then the per-service
// secrets files of installRoot, in the order stack-dotenv-install does it on an appliance
// (InstallDotenv): nothing may render a compose file before both are there.
func installStackDotenvForTest(t *testing.T, installRoot, envFile string, gen SecretVars) {
	t.Helper()
	if err := MergeDotenv(envFile, SecretVars{}, gen); err != nil {
		t.Fatal(err)
	}
	if err := WriteServiceSecretsFromDotenv(installRoot, envFile); err != nil {
		t.Fatal(err)
	}
}
