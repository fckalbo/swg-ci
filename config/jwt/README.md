# JWT keys (`config/jwt/`)

Active signing material **`private.pem`** and **`public.pem`** must **not** be committed. They are listed in the repo root `.gitignore`.

## Quick local setup (examples)

Bundled **`*.pem.example`** files are **RSA dev keys** for contributors who need a working pair immediately:

```bash
cp config/jwt/private.pem.example config/jwt/private.pem
cp config/jwt/public.pem.example config/jwt/public.pem
chmod 600 config/jwt/private.pem
```

Then mint a token, for example:

```bash
python3 scripts/identity/generate_jwt.py --sub bench --tenant_id global --exp_minutes 15
```

## Production-style keys (recommended: EC P-256 / ES256)

Generate a **new** keypair (do not reuse the examples):

```bash
openssl ecparam -name prime256v1 -genkey -noout -out config/jwt/private.pem
openssl ec -in config/jwt/private.pem -pubout -out config/jwt/public.pem
chmod 600 config/jwt/private.pem
```

The sidecar and `scripts/identity/generate_jwt.py` **infer** `RS256` vs `ES256` from the PEM type. OIDC / Keycloak tokens remain **RS256** via JWKS.

See the root **`README.md`** section **JWT keys & classify authentication** for classify `jwt_token` vs `Authorization: Bearer` behaviour.
