package pac

import "testing"

func TestRefuseDefaultPACFile(t *testing.T) {
	def := `C:\ProgramData\AI-SWG\pilot\proxy.pac`
	cases := []struct {
		out, mode string
		want      bool
	}{
		{def, "direct", true},
		{def, "DIRECT", true},
		{def, "pac", false},
		{`D:\tmp\out.pac`, "direct", false},
		{def, "", false},
	}
	for _, tc := range cases {
		if got := RefuseDefaultPACFile(tc.out, def, tc.mode); got != tc.want {
			t.Fatalf("out=%s mode=%s got %v want %v", tc.out, tc.mode, got, tc.want)
		}
	}
}
