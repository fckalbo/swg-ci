package update

import "testing"

// Same table as tests/productization/image/test_build_qcow2_release_version.sh: the image build only records
// an installed release version this parser accepts (build-qcow2.sh release_version_ok).
func TestReleaseVersionGrammarMatchesImageBuild(t *testing.T) {
	for _, v := range []string{"r1.1.0", "1.1.0", "R2.0.1", "1", "1.2", "r1.1.0+3", "10.20.30+0"} {
		if _, err := parseReleaseVersion(v); err != nil {
			t.Errorf("must accept %q: %v", v, err)
		}
	}
	// "r1.1.0 " is accepted here (TrimSpace) but refused by the stricter shell check; everything else is
	// refused by both.
	for _, v := range []string{"r1.1.0-pc63e950c", "v1.0.7", "1.1.0.4", "1.1.0+x", "1.1.0+", "", "r", "1..0", "-1.0.0", "1.1.0;id"} {
		if _, err := parseReleaseVersion(v); err == nil {
			t.Errorf("must refuse %q", v)
		}
	}
}
