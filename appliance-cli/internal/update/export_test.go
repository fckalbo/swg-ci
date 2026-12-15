package update

// SetAfterStageHookForTest installs a post-stage callback for unit tests.
// Pass nil to clear. Defined only in _test.go so product builds have no setter.
func SetAfterStageHookForTest(fn func(stageDir string)) {
	afterStageHook = fn
}
