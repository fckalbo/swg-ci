package setup

// collectReviewIssues lists all blocking issues for the review screen (no recursion).
func collectReviewIssues(d Draft) []StepIssue {
	return CollectApplyIssues(d)
}
