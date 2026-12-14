package setup

import "github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"

// readEdition reads /etc/amastan/edition; tests replace it.
var readEdition = edition.Read

// PackForEdition is the pack an edition image installs.
func PackForEdition(ed edition.Edition) (PackID, bool) {
	switch ed {
	case edition.Lite:
		return PackCommunityLite, true
	case edition.Community:
		return PackCommunityStandard, true
	default:
		return "", false
	}
}

// applyEditionPreset fixes the pack to the image's edition, if it has one.
// It reports whether a preset applies.
func applyEditionPreset(d *Draft, hw Hardware) bool {
	ed, ok := readEdition()
	if !ok {
		return false
	}
	pack, ok := PackForEdition(ed)
	if !ok {
		return false
	}
	d.Edition = ed
	d.Pack = pack
	d.Layout = SuggestLayout(hw, pack)
	return true
}

// presetFitIssue is the Pack screen's refusal for a preset edition the box is too small for.
func presetFitIssue(d Draft) []StepIssue {
	if d.Edition == "" {
		return nil
	}
	p, ok := PackByID(d.Pack)
	if !ok || AssessFit(d.Hardware, p) != FitFail {
		return nil
	}
	return []StepIssue{{Field: "pack", Level: "error", Message: "this server is below the minimum for " + displayPackIDName(d.Pack)}}
}
