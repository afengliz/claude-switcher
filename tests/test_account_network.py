"""Account/network switching: isolated fixtures, fake controller and fake curl only."""
import contextlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'core/claude-switch.sh').read_text()
PYTHON = SOURCE.split("<<'PY_CLASH_RULES'\n", 1)[1].split('\nPY_CLASH_RULES', 1)[0]


def helper():
    scope = {'__name__': 'account_network_test'}
    exec(compile(PYTHON, '<clash-rules>', 'exec'), scope)
    return scope


class AccountNetworkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = self.root / 'state'
        self.base.mkdir()
        (self.base/'webrtc-policy').write_text('reject\n')
        self.clash = self.root / 'clash'
        (self.clash / 'profiles').mkdir(parents=True)
        self.script = self.clash / 'profiles/Script.js'
        self.script.write_text('function main(config) { return config; }\n')
        self.h = helper()
        self.binding = {'B': {'node': 'node-b', 'expected_ip': '8.8.8.8', 'country': 'SG'}}
        self.output = io.StringIO()
        self.redirect = contextlib.redirect_stdout(self.output)
        self.redirect.__enter__()
        self.addCleanup(self.redirect.__exit__, None, None, None)

    def action(self, action, *args):
        self.h['network_action'](action, self.clash, self.base, 'Claude', args)

    def save(self):
        self.action('network-set', json.dumps(self.binding))

    def install_fake_controller(self, fail_probe=False, wrong_selection=False):
        self.selected = 'node-a'
        self.calls = []
        offset = len(self.h['expected_rules']())
        self.rules = [{} for _ in range(offset)] + [
            {'type': 'Domain', 'payload': 'www.cloudflare.com', 'proxy': 'Claude'},
            {'type': 'ProcessPathRegex', 'payload': '^/Applications/Claude[.]app/Contents/.*', 'proxy': 'Claude'}]

        def api(endpoint, secret, path, method='GET', body=None):
            self.calls.append((path, method, body))
            if method == 'PUT':
                self.selected = body['name']
                return {}
            if path == '/configs':
                return {'mode': 'rule', 'find-process-mode': 'always'}
            if path == '/rules':
                return {'rules': self.rules}
            if path == '/proxies':
                now = 'node-a' if wrong_selection else self.selected
                return {'proxies': {'Claude': {'type': 'Selector', 'all': ['node-a', 'node-b'], 'now': now},
                                    'node-a': {'type': 'Vless'}, 'node-b': {'type': 'Vless'}}}
            raise AssertionError(path)
        self.h['api_get'] = api
        self.h['controller_config'] = lambda _: (('http', '127.0.0.1', 9999), 'secret')
        self.h['verify_runtime'] = lambda *args: None
        self.probe_fail = fail_probe

    def probe(self, args, **kwargs):
        self.assertEqual(self.selected, 'node-b')
        self.assertIn('--proxy', args)
        self.assertNotIn('HTTPS_PROXY', kwargs['env'])
        return types.SimpleNamespace(returncode=0, stdout='ip=' + ('1.1.1.1' if self.probe_fail else '8.8.8.8') + '\nloc=SG\n')

    def test_save_is_private_and_routes_are_idempotent(self):
        self.save()
        first = self.script.read_text()
        self.save()
        self.assertEqual(first, self.script.read_text())
        self.assertEqual((self.base/'account-network.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual(first.count('// >>> account-network routes >>>'), 1)
        self.assertIn('PROCESS-PATH-REGEX', first)
        self.assertIn('www.cloudflare.com', first)
        self.assertIn("find-process-mode", first)

    def test_disabling_removes_binding_and_only_managed_wrapper(self):
        self.save()
        self.action('network-set', '{}')
        self.assertFalse((self.base/'account-network.json').exists())
        self.assertEqual(self.script.read_text().strip(), 'function main(config) { return config; }')

    def test_rejects_invalid_private_ip_country_and_direct(self):
        for key, value in [('expected_ip', '127.0.0.1'), ('expected_ip', 'invalid'), ('country', 'CN'), ('node', 'DIRECT')]:
            item = dict(self.binding['B']); item[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(SystemExit):
                self.action('network-set', json.dumps({'B': item}))
        self.assertFalse((self.base/'account-network.json').exists())

    def test_symlink_config_is_not_followed(self):
        other = self.root/'other'; other.write_text('{}')
        (self.base/'account-network.json').symlink_to(other)
        with self.assertRaises(SystemExit): self.action('network-get')
        self.assertEqual(other.read_text(), '{}')

    def test_switch_selects_then_verifies_exit(self):
        self.save(); self.install_fake_controller()
        with patch('subprocess.run', side_effect=self.probe): self.action('network-apply', 'B', 'SG')
        self.assertEqual(self.selected, 'node-b')
        self.assertNotIn('8.8.8.8', self.output.getvalue())

    def test_mismatch_restores_original_selector(self):
        self.save(); self.install_fake_controller(fail_probe=True)
        with patch('subprocess.run', side_effect=self.probe), self.assertRaises(SystemExit):
            self.action('network-apply', 'B', 'SG')
        self.assertEqual(self.selected, 'node-a')

    def test_target_without_binding_and_country_mismatch_never_connect(self):
        self.save(); self.install_fake_controller()
        for slot, country in [('A', 'SG'), ('B', 'US')]:
            with self.assertRaises(SystemExit): self.action('network-apply', slot, country)
        self.assertEqual(self.calls, [])

    def test_conflicting_process_route_stops_before_switch(self):
        self.save(); self.install_fake_controller()
        self.rules[-1]['proxy'] = 'Pinned-Other-Exit'
        with self.assertRaises(SystemExit): self.action('network-apply', 'B', 'SG')
        self.assertFalse(any(method == 'PUT' for _, method, _ in self.calls))

    def test_selection_drift_is_a_failure(self):
        self.save(); self.install_fake_controller(wrong_selection=True)
        with patch('subprocess.run', side_effect=self.probe), self.assertRaises(SystemExit):
            self.action('network-apply', 'B', 'SG')
        self.assertEqual(self.selected, 'node-a')

    def test_startup_verification_does_not_mutate_selector(self):
        self.save(); self.install_fake_controller()
        self.selected = 'node-b'
        with patch('subprocess.run', side_effect=self.probe): self.action('network-verify', 'B', 'SG')
        self.assertFalse(any(method == 'PUT' for _, method, _ in self.calls))

    def test_startup_verification_refuses_changed_node(self):
        self.save(); self.install_fake_controller()
        with self.assertRaises(SystemExit): self.action('network-verify', 'B', 'SG')
        self.assertFalse(any(method == 'PUT' for _, method, _ in self.calls))

    def test_requires_explicit_reject_policy(self):
        (self.base/'webrtc-policy').write_text('proxy')
        with self.assertRaises(SystemExit): self.save()
        self.assertFalse((self.base/'account-network.json').exists())
        self.assertNotIn('account-network routes', self.script.read_text())

    def test_reversed_script_markers_are_not_overwritten(self):
        self.script.write_text('function main(c){return c;}\n// <<< account-network routes <<<\n// >>> account-network routes >>>')
        before = self.script.read_text()
        with self.assertRaises(SystemExit): self.save()
        self.assertEqual(before, self.script.read_text())

    def test_controller_put_uses_json_and_accepts_204(self):
        scope = helper()
        connection = types.SimpleNamespace(sock=None)
        calls = []
        connection.request = lambda *args, **kwargs: calls.append((args, kwargs))
        connection.getresponse = lambda: types.SimpleNamespace(status=204)
        connection.close = lambda: None
        with patch('http.client.HTTPConnection', return_value=connection):
            self.assertEqual(scope['api_get'](('http','127.0.0.1',9999), 'secret', '/proxies/x', 'PUT', {'name':'node-b'}), {})
        self.assertEqual(json.loads(calls[0][1]['body']), {'name':'node-b'})
        self.assertEqual(calls[0][1]['headers']['Authorization'], 'Bearer secret')


class SwitchOrderTests(unittest.TestCase):
    def test_network_gate_precedes_archive_for_all_targets(self):
        # Execute the real switch function up to a controlled network failure.
        body = re.search(r'(?ms)^switch_to\(\) \{\n.*?^\}', SOURCE).group()
        for target in ['A', 'B']:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                root = Path(temp); (root/'current').write_text('A')
                (root/'account-network.json').write_text('{}')
                harness = '''set -u
BASE="$1"; DATA="$1/live"; PROXY_MODE=clash-verge; COUNTRY_TARGET=SG
valid_account(){ return 0; }
cli_lock_acquire(){ echo lock; }
quit_claude(){ echo desktop-closed; }
quit_cli(){ echo cli-closed; }
clash_rules(){ echo route; return 1; }
archive_current(){ echo SHOULD-NOT-ARCHIVE; }
open(){ echo SHOULD-NOT-LAUNCH; }
'''
                result = subprocess.run(['/bin/bash','-c',harness+body+'\nswitch_to "$2"','fixture',temp,target],capture_output=True,text=True)
                self.assertEqual(result.returncode,1)
                self.assertEqual(result.stdout.splitlines(), ['lock','desktop-closed','cli-closed','route'])
                self.assertEqual((root/'current').read_text(),'A')


    def test_new_account_is_launched_only_after_route_audit_and_second_verification(self):
        body = re.search(r'(?ms)^switch_to\(\) \{\n.*?^\}', SOURCE).group()
        for audit_status in [0, 1]:
            with self.subTest(audit_status=audit_status), tempfile.TemporaryDirectory() as temp:
                root = Path(temp); (root/'current').write_text('A')
                (root/'account-network.json').write_text('{}')
                (root/'live').mkdir(); (root/'live/marker').write_text('original')
                harness = r'''set -u
BASE="$1"; DATA="$1/live"; PROXY_MODE=clash-verge; COUNTRY_TARGET=SG
valid_account(){ return 0; }
cli_lock_acquire(){ return 0; }
quit_claude(){ echo desktop >> "$BASE/events"; }
quit_cli(){ echo cli >> "$BASE/events"; }
clash_rules(){ echo "$1" >> "$BASE/events"; }
check(){ echo audit >> "$BASE/events"; return "$3"; }
archive_current(){ echo archive >> "$BASE/events"; }
log(){ :; }
open(){ echo launch >> "$BASE/events"; }
'''
                # check's own arguments are empty; use a variable for its result.
                harness = harness.replace('return "$3"', 'return "$AUDIT_STATUS"') + '\nAUDIT_STATUS="$3"\n'
                run = subprocess.run(['/bin/bash', '-c', harness + body + '\nswitch_to B', 'fixture', temp, 'B', str(audit_status)], capture_output=True, text=True)
                events = (root/'events').read_text().splitlines()
                if audit_status:
                    self.assertEqual(run.returncode, 1)
                    self.assertEqual(events, ['desktop','cli','network-apply','audit'])
                    self.assertEqual((root/'current').read_text(), 'A')
                    self.assertEqual((root/'live/marker').read_text(), 'original')
                else:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertLess(events.index('network-apply'), events.index('archive'))
                    self.assertLess(events.index('audit'), events.index('archive'))
                    self.assertEqual(events[-2:], ['network-verify','launch'])
                    self.assertEqual((root/'current').read_text().strip(), 'B')


if __name__ == '__main__': unittest.main()
