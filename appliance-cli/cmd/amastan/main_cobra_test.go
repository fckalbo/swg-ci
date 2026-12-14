package main

import (
	"bytes"
	"testing"
)

func TestCobraStatusHelpAndUsageParity(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantOut  string
		wantErr  string
		wantExit int
	}{
		{
			name: "status help",
			args: []string{"status", "--help"},
			wantErr: "Usage: amastan status [--json] [--root DIR] [--state-dir DIR]\n" +
				"  -json\n    \tprint machine-readable JSON\n" +
				"  -root string\n    \tproject directory (default \"/home/swg/swg-project\")\n" +
				"  -state-dir string\n    \tself-test state directory (default depends on installation)\n",
		},
		{
			name: "status unexpected argument",
			args: []string{"status", "unexpected"},
			wantErr: "status: unexpected argument \"unexpected\"\n" +
				"Usage: amastan status [--json] [--root DIR] [--state-dir DIR]\n" +
				"  -json\n    \tprint machine-readable JSON\n" +
				"  -root string\n    \tproject directory (default \"/home/swg/swg-project\")\n" +
				"  -state-dir string\n    \tself-test state directory (default depends on installation)\n",
			wantExit: 2,
		},
		{
			name:     "unknown command",
			args:     []string{"unknown"},
			wantErr:  "unknown command \"unknown\"\n\n" + usage,
			wantExit: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			gotExit := execute(tt.args, &stdout, &stderr)
			if gotExit != tt.wantExit {
				t.Errorf("exit code = %d, want %d", gotExit, tt.wantExit)
			}
			if got := stdout.String(); got != tt.wantOut {
				t.Errorf("stdout = %q, want %q", got, tt.wantOut)
			}
			if got := stderr.String(); got != tt.wantErr {
				t.Errorf("stderr = %q, want %q", got, tt.wantErr)
			}
		})
	}
}
