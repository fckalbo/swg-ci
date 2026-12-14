#!/usr/bin/env bash
# Import-check the new package inside sidecar-a (pytest is not in the image).
set -euo pipefail
docker exec swg-project-sidecar-a-1 python -c "
from app.directory_sync.models import PolicyValidationError, validate_selected_ous, InventoryRecord
from app.directory_sync.ldap_browse import build_ou_tree
from app.directory_sync.drift import compute_drift
from app.notifications.catalog import EVENT_CATALOG, get_entry
assert 'identity.directory_drift' in EVENT_CATALOG
assert 'identity.sync_failed' in EVENT_CATALOG
try:
    validate_selected_ous([''])
    raise SystemExit('empty DN should fail')
except PolicyValidationError:
    pass
try:
    validate_selected_ous(['CN=Administrator,CN=Users,DC=x'], bind_dn='CN=Administrator,CN=Users,DC=x')
    raise SystemExit('bind DN should fail')
except PolicyValidationError:
    pass
tree = build_ou_tree([
    {'dn': 'OU=Lab,DC=x', 'name': 'Lab'},
    {'dn': 'OU=Users,OU=Lab,DC=x', 'name': 'Users'},
])
assert tree[0].name == 'Lab' and tree[0].children[0].name == 'Users'
snap = [InventoryRecord('u1','user','alice','OU=Lab,DC=x','t')]
live = [InventoryRecord('u1','user','alice','OU=Lab,DC=x','t'), InventoryRecord('u2','user','bob','OU=Lab,DC=x','t')]
d = compute_drift(snap, live)
assert d.added == 1 and d.removed == 0
from app.directory_sync.routes import router
paths = sorted({getattr(r, 'path', '') for r in router.routes})
for p in ('/admin/directory/ous', '/admin/directory/sync-policy', '/admin/directory/sync'):
    assert p in paths, paths
print('OK: directory_sync package + catalog + routes in sidecar-a')
"
echo "OK: sidecar-a import check"
