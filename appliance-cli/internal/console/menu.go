package console

// MenuItem is one numbered console menu entry (doc 24 c1).
type MenuItem struct {
	Number int
	// LabelKey is an i18n key under console.menu.<n>.label.
	LabelKey string
	// SlugKey is the dim command suffix (the CLI verb that does the same).
	SlugKey string
	// Page is the in-console destination when selected.
	Page PageKind
}

// PageKind selects which sub-screen opens from the home menu.
type PageKind int

const (
	PageHome PageKind = iota
	PageStatusDetail
	PageSelfTest
	PageUnlockPassword
	PageUnlockRecovery
	PageAdminName
	PageSupport
	PageGuard
)

// Menu returns the home-menu entries. Only entries that do something are listed:
// the ten "planned" placeholders (network, certificates, updates, ...) were removed
// so the menu does not promise actions the console cannot perform.
func Menu() []MenuItem {
	return []MenuItem{
		{1, "console.menu.1.label", "console.menu.1.slug", PageStatusDetail},
		{2, "console.menu.2.label", "console.menu.2.slug", PageSelfTest},
		{3, "console.menu.3.label", "console.menu.3.slug", PageAdminName},
		{4, "console.menu.4.label", "console.menu.4.slug", PageSupport},
		{5, "console.menu.5.label", "console.menu.5.slug", PageGuard},
	}
}
