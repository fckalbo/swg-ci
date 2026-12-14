#!/usr/bin/env bash
# Import-check browser catalog inside sidecar-a (pytest is not in the image).
set -euo pipefail
docker exec swg-project-sidecar-a-1 python -c "
from app.browser_catalog.catalog import ALLOWED_BROWSER_IDS, catalog_public, get_entry
from app.browser_catalog.inventory import normalize_installed, fleet_summary
from app.browser_catalog.policy import browser_policy_keys
from app.browser_catalog.deploy import available_software, package_url, software_for_device
from app.browser_catalog.reachability import classify_windows_endpoints, is_windows_os
from app.notifications.catalog import EVENT_CATALOG
from datetime import datetime, timedelta, timezone

ids = {item['id'] for item in catalog_public()}
assert ids == set(ALLOWED_BROWSER_IDS)
assert 'opera' not in ids
assert get_entry('edge').deployable is False
assert get_entry('brave').upload_only is True
rows = normalize_installed([
    {'id': 'chrome', 'version': '131'},
    {'id': 'opera', 'version': '1'},
    {'id': 'edge', 'version': '120'},
])
assert rows == [{'id': 'chrome', 'version': '131'}, {'id': 'edge', 'version': '120'}]
summary = fleet_summary([{'installed_browsers': [{'id': 'edge'}, {'id': 'chrome'}]}])
assert summary['edge'] == 1 and summary['chrome'] == 1
keys = browser_policy_keys(gateway=True)
assert keys['firefox']['DnsOverHttpsMode'] == 'off'
assert keys['brave']['DnsOverHttpsMode'] == 'off'
assert keys['edge']['ProxySettings'] == 1
rows = software_for_device(
    deploy={'browser_ids': ['chrome', 'edge'], 'target': 'all', 'device_ids': []},
    packages=[{'browser_id': 'chrome', 'version': 'v1', 'sha256': 'abc', 'ready': True}],
    device_id='d1',
    public_base='http://192.168.122.79:8010',
)
assert rows[0]['url'] == 'http://192.168.122.79:8010/pilot/packages/chrome/v1'
overlay = software_for_device(
    deploy={'browser_ids': ['chrome'], 'target': 'devices', 'device_ids': ['only']},
    packages=[{'browser_id': 'firefox', 'version': 'esr', 'sha256': 'f', 'ready': True},
              {'browser_id': 'chrome', 'version': 'v1', 'sha256': 'abc', 'ready': True}],
    device_id='other',
    extra_ids=['firefox', 'opera'],
)
assert [r['id'] for r in overlay] == ['firefox']
assert [r['id'] for r in available_software([{'browser_id': 'chrome', 'version': 'v1', 'sha256': 'abc', 'ready': True}])] == ['chrome']
assert package_url('firefox', 'esr') == '/pilot/packages/firefox/esr'
assert 'endpoint.unreachable' in EVENT_CATALOG
assert not is_windows_os('linux')
now = datetime(2026, 10, 21, 21, 0, tzinfo=timezone.utc)
ok, miss = classify_windows_endpoints([
    {'hostname': 'WIN11-01', 'os': 'windows', 'status': 'active', 'last_heartbeat': now - timedelta(minutes=2)},
    {'hostname': 'diplomacy-smoke', 'os': 'linux', 'status': 'active', 'last_heartbeat': now - timedelta(minutes=1)},
    {'hostname': 'STALE-WIN', 'os': 'windows', 'status': 'active', 'last_heartbeat': now - timedelta(hours=2)},
], now=now, window_seconds=900)
assert [d['hostname'] for d in ok] == ['WIN11-01']
assert [d['hostname'] for d in miss] == ['STALE-WIN']
from app.browser_catalog.routes import admin_router, pilot_router
admin_paths = {getattr(r, 'path', '') for r in admin_router.routes}
pilot_paths = {getattr(r, 'path', '') for r in pilot_router.routes}
for p in ('/admin/browsers/catalog', '/admin/browsers/fleet', '/admin/browsers/packages', '/admin/browsers/deploy', '/admin/browsers/devices/{device_id}/software'):
    assert p in admin_paths, admin_paths
assert '/pilot/packages/{browser_id}/{version}' in pilot_paths, pilot_paths
assert '/pilot/software/request' in pilot_paths, pilot_paths
print('OK: browser_catalog package + policy + routes in sidecar-a')
"
echo "OK: sidecar-a browser catalog import check"
