package sessionlock

// FakeAuthenticator returns configured outcomes without touching PAM.
type FakeAuthenticator struct {
	Password string
	Err      error
}

func (f FakeAuthenticator) VerifyPassword(username, password string) (bool, error) {
	if f.Err != nil {
		return false, f.Err
	}
	if username != ConsoleUser {
		return false, nil
	}
	return password == f.Password, nil
}
