package ui

// RenderSetupChrome draws frame, steps, and footer without step-specific content (D-3 chrome tests).
func RenderSetupChrome(t Theme, cat *Catalog, current int) string {
	if cat == nil {
		cat = DefaultCatalog()
	}
	InstallColorProfile(t.Mode)
	g := NewGrid(t)
	DrawFrame(g, t, cat.T("frame.setup_title"))
	steps := SetupSteps(current, nil)
	DrawStepList(g, t, cat, steps, current)
	DrawSetupFooter(g, t, cat, current, len(steps), FooterSetup)
	return g.Render(t)
}
