package stackenv

// MongoAccount is a Mongo account (in the admin database) that one content worker signs in
// with instead of root (F-131, W3-K r4). The account and its role are created and kept in
// line by scripts/runtime/mongo-rs-init-compose.sh at every start; its password is a
// generated stack .env key (GenerateSecrets), handed to mongo-rs-init in mongodb.env and, as
// a MONGODB_URI built for this account only, to the worker's own secrets file.
type MongoAccount struct {
	// User is the account name. Not a setting: the init script creates exactly these names.
	User string
	// PasswordKey is the stack .env key of its password.
	PasswordKey string
}

// ContentMongoAccounts lists the accounts of ServiceSecretFiles, in table order (the table is
// the one place they are named on the Go side).
func ContentMongoAccounts() []MongoAccount {
	var out []MongoAccount
	for _, f := range ServiceSecretFiles {
		if f.MongoAccount != nil {
			out = append(out, *f.MongoAccount)
		}
	}
	return out
}
