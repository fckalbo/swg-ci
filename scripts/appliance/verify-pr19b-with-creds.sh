#!/usr/bin/env bash
set -euo pipefail
export LDAP_TEST_USER="${LDAP_TEST_USER:-dev.alice}"
export LDAP_TEST_PASSWORD="${LDAP_TEST_PASSWORD:-Lab!Pass2026#Xk9}"
exec /home/swg/swg-project/scripts/appliance/verify-pr19b-directory-login.sh
