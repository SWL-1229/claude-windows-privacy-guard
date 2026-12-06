"""Offline unit & fail-closed regression tests for stability & reboot fixes.

No live processes, network probes, UI input, or production state mutations.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT), str(ROOT / 'privacy-qa'), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import environment_lease as leases
import environment_watchdog as watchdog
import brave_browser_launch as brave_launch
import manual_browser_launch as manual_launch


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ndl = _load('ndl_stability_under_test', HERE / 'native_desktop_launch.py')
rtc = _load('rtc_stability_under_test', HERE / 'native_rtc_policy.py')

TARGET = {'pid': 500, 'creation': '01dd827b00001234',
          'image': r'c:\program files\windowsapps\claude_18.19841.0.0_x64__pzs8sxrjxfjjc\app\claude.exe'}
NONCE = '0123456789abcdef0123456789abcdef'
SOURCE_SHA = 'a' * 64


def sample_runtime_proof(now=1700000000.0, *, origin='https://claude.ai',
                         tz='America/Denver', lang='en-US', jan=420, jul=360,
                         top_frame=True, page_age=0.2, rtc_age=0.1,
                         include_page=True, policy='disable_non_proxied_udp'):
    meta = {
        'nonce': NONCE, 'origin': origin, 'topFrame': top_frame,
        'timeZone': tz, 'language': lang, 'januaryOffset': jan, 'julyOffset': jul,
        'epoch': int((now - page_age) * 1000),
    }
    return {
        'schema': 1,
        'kind': 'native-electron-rtc-policy-v1',
        'pid': TARGET['pid'],
        'creation': TARGET['creation'],
        'nonce': NONCE,
        'sourceSha256': SOURCE_SHA,
        'listenerAttached': True,
        'ok': True,
        'policy': policy,
        'webContents': [{'id': 1, 'policy': policy}, {'id': 2, 'policy': policy}],
        'claudeWebContents': [2],
        'pageMetadata': [{'id': 2, 'metadata': meta}] if include_page else [],
        'pagePolls': 10,
        'pageErrors': 0,
        'failures': 0,
        'writes': 20,
        'writeFailures': 0,
        'epoch': int((now - rtc_age) * 1000),
    }


class NativeRtcEnvironmentTests(unittest.TestCase):
    def test_valid_runtime_and_environment_proof_pass(self):
        now = 1700000000.0
        val = sample_runtime_proof(now, page_age=0.5, rtc_age=0.1)
        self.assertAlmostEqual(rtc.validate_value(val, TARGET, NONCE, SOURCE_SHA, now), now - 0.1, places=3)
        env = rtc.validate_environment(val, TARGET, NONCE, SOURCE_SHA, now)
        self.assertAlmostEqual(env['checked_at'], now - 0.5, places=3)
        self.assertEqual(env['environment']['origin'], 'https://claude.ai')
        self.assertEqual(env['environment']['timeZone'], 'America/Denver')

    def test_install_snapshot_without_page_metadata_fails_environment_proof(self):
        now = 1700000000.0
        val = sample_runtime_proof(now, include_page=False)
        rtc.validate_value(val, TARGET, NONCE, SOURCE_SHA, now)
        with self.assertRaisesRegex(ValueError, 'native_page_metadata_missing'):
            rtc.validate_environment(val, TARGET, NONCE, SOURCE_SHA, now)

    def test_stale_page_or_stale_rtc_each_fail_independently(self):
        now = 1700000000.0
        with self.assertRaisesRegex(ValueError, 'native_page_metadata_expired'):
            rtc.validate_environment(sample_runtime_proof(now, page_age=4.2, rtc_age=0.1), TARGET, NONCE, SOURCE_SHA, now)
        with self.assertRaisesRegex(ValueError, 'native_rtc_proof_invalid'):
            rtc.validate_environment(sample_runtime_proof(now, page_age=0.1, rtc_age=4.2), TARGET, NONCE, SOURCE_SHA, now)

    def test_offline_origin_strictly_gated_by_flag(self):
        now = 1700000000.0
        val = sample_runtime_proof(now, origin='null')
        with self.assertRaisesRegex(ValueError, 'native_page_origin_invalid'):
            rtc.validate_environment(val, TARGET, NONCE, SOURCE_SHA, now, allow_offline_origin=False)
        ok = rtc.validate_environment(val, TARGET, NONCE, SOURCE_SHA, now, allow_offline_origin=True)
        self.assertEqual(ok['environment']['origin'], 'null')
        evil = sample_runtime_proof(now, origin='https://claude.ai.evil.invalid')
        with self.assertRaisesRegex(ValueError, 'native_page_origin_invalid'):
            rtc.validate_environment(evil, TARGET, NONCE, SOURCE_SHA, now, allow_offline_origin=True)

    def test_environment_mismatches_all_fail_closed(self):
        now = 1700000000.0
        bad_cases = [
            {'tz': 'Asia/Shanghai'},
            {'tz': 'America/New_York'},
            {'lang': 'zh-CN'},
            {'jan': 300, 'jul': 240},
            {'top_frame': False},
            {'policy': 'default'},
        ]
        for kwargs in bad_cases:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    rtc.validate_environment(sample_runtime_proof(now, **kwargs), TARGET, NONCE, SOURCE_SHA, now)

    def test_unverified_second_claude_webcontents_rejected(self):
        now = 1700000000.0
        val = sample_runtime_proof(now)
        val['webContents'].append({'id': 3, 'policy': 'disable_non_proxied_udp'})
        val['claudeWebContents'] = [2, 3]
        with self.assertRaisesRegex(ValueError, 'native_page_metadata_missing'):
            rtc.validate_environment(val, TARGET, NONCE, SOURCE_SHA, now)

    def test_transient_read_retries_only_transient_codes(self):
        calls = [0]
        fake_leases = Mock()
        fake_leases.LeaseError = leases.LeaseError

        def read_json(path, root):
            calls[0] += 1
            if calls[0] < 3:
                raise leases.LeaseError('lease_record_sharing_violation')
            return {'ok': True}

        fake_leases.read_json.side_effect = read_json
        self.assertEqual(rtc._read_runtime_json(ROOT, fake_leases), {'ok': True})
        self.assertEqual(calls[0], 3)

        fake_leases.read_json.side_effect = leases.LeaseError('lease_path_invalid')
        calls[0] = 0
        with self.assertRaisesRegex(leases.LeaseError, 'lease_path_invalid'):
            rtc._read_runtime_json(ROOT, fake_leases)



    def test_expected_electron_version_derives_from_binary_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            good = root / 'claude-good.exe'
            good.write_bytes(b'MZ...Electron/45.6.1\x00...Electron/45.6.1\x00')
            self.assertEqual(rtc._expected_electron_version({'image': str(good)}), '45.6.1')

            missing = root / 'claude-none.exe'
            missing.write_bytes(b'MZ...no-marker-here')
            with self.assertRaisesRegex(ValueError, 'inspector_process_invalid'):
                rtc._expected_electron_version({'image': str(missing)})

            ambig = root / 'claude-ambig.exe'
            ambig.write_bytes(b'MZ...Electron/45.4.1\x00...Electron/45.6.1\x00')
            with self.assertRaisesRegex(ValueError, 'inspector_process_invalid'):
                rtc._expected_electron_version({'image': str(ambig)})

            # Non-existent offline fixture path falls back to EXPECTED_ELECTRON
            self.assertEqual(rtc._expected_electron_version({'image': str(root / 'missing.exe')}), rtc.EXPECTED_ELECTRON)


class WatchdogNativeArgumentsTests(unittest.TestCase):
    def _valid_argv(self):
        return [
            TARGET['image'],
            '--proxy-server=http://127.0.0.1:17894',
            '--proxy-bypass-list=<-loopback>',
            '--disable-quic',
            '--disable-background-timer-throttling',
            '--webrtc-ip-handling-policy=disable_non_proxied_udp',
            '--lang=en-US',
            '--accept-lang=en-US,en',
            '--disable-backgrounding-occluded-windows',
        ]

    def test_valid_claude_arguments_pass(self):
        reader = Mock()
        reader.read_arguments.return_value = self._valid_argv()
        self.assertTrue(watchdog.require_native_claude_arguments(
            TARGET, identify=lambda pid: TARGET if pid == TARGET['pid'] else None,
            same_identity=leases.same_identity, reader=reader))

    def test_forbidden_or_missing_claude_arguments_fail_closed(self):
        bad_variants = [
            self._valid_argv()[:-1],  # missing --disable-backgrounding-occluded-windows
            self._valid_argv() + ['--no-proxy-server'],
            self._valid_argv() + ['--enable-quic'],
            self._valid_argv() + ['--inspect=6665'],
            self._valid_argv() + ['--remote-debugging-port=9222'],
            self._valid_argv() + ['--type=renderer'],
            [r'C:\Windows\System32\notepad.exe'] + self._valid_argv()[1:],
        ]
        for argv in bad_variants:
            with self.subTest(argv=argv):
                reader = Mock()
                reader.read_arguments.return_value = argv
                with self.assertRaisesRegex(leases.LeaseError, 'native_claude_arguments_invalid'):
                    watchdog.require_native_claude_arguments(
                        TARGET, identify=lambda pid: TARGET if pid == TARGET['pid'] else None,
                        same_identity=leases.same_identity, reader=reader)


class SharedAccessAndIngressHoldTests(unittest.TestCase):
    def _backend(self):
        b = ndl.WindowsBackend.__new__(ndl.WindowsBackend)
        b.root = ROOT
        b.pythonw = Path(r'C:\Python\pythonw.exe')
        b.runtime = {'core_executable': r'C:\Core\verge-mihomo.exe'}
        b.guard = Mock()
        return b

    def test_sharedaccess_wildcard_rejected_unless_bootstrap_and_exact_service(self):
        b = self._backend()
        snap = {
            'tcp': [],
            'udp': [{'LocalAddress': '0.0.0.0', 'LocalPort': 53, 'OwningProcess': 5032}],
            'processes': [],
        }
        b.is_sharedaccess_dns_owner = Mock(return_value=True)
        # Strict default mode (e.g. --diagnose) still refuses!
        with self.assertRaisesRegex(ndl.LaunchError, 'service_identity_mismatch'):
            b.check_services(snap)
        # Bootstrap mode allows starting dns_service.py ONLY for verified SharedAccess!
        roles = b.check_services(snap, allow_dns_bootstrap=True)
        self.assertIsNone(roles['dns_udp'])
        self.assertIsNone(roles['dns_tcp'])
        b.is_sharedaccess_dns_owner.assert_called_once_with(5032)

        # Non-SharedAccess wildcard owner MUST fail closed even in bootstrap mode!
        b.is_sharedaccess_dns_owner = Mock(return_value=False)
        with self.assertRaisesRegex(ndl.LaunchError, 'service_identity_mismatch'):
            b.check_services(snap, allow_dns_bootstrap=True)

        # IPv6 wildcard MUST fail closed even in bootstrap mode!
        snap_v6 = {
            'tcp': [],
            'udp': [{'LocalAddress': '::', 'LocalPort': 53, 'OwningProcess': 5032}],
            'processes': [],
        }
        b.is_sharedaccess_dns_owner = Mock(return_value=True)
        with self.assertRaisesRegex(ndl.LaunchError, 'service_identity_mismatch'):
            b.check_services(snap_v6, allow_dns_bootstrap=True)

    def test_ingress_follow_hold_detection_strict_and_fail_closed(self):
        folder = Path(tempfile.mkdtemp(prefix='ingress-hold-test-')).resolve()
        try:
            token = 'f' * 64
            owner_doc = {'kind': 'claude-ingress-follow-v1', 'token': token}
            (folder / 'ingress-follow-owner.json').write_text(json.dumps(owner_doc), encoding='utf-8')
            (folder / 'hold.block').write_text(json.dumps(owner_doc), encoding='utf-8')
            owner = {'pid': 10, 'creation': '0123456789abcdef', 'image': r'C:\Python\pythonw.exe'}
            hold = ndl.OwnedHold(folder, owner, lambda _: False)
            self.assertTrue(hold.is_ingress_follow_hold())

            # Wrong token -> False
            (folder / 'hold.block').write_text(json.dumps({'kind': 'claude-ingress-follow-v1', 'token': '0' * 64}), encoding='utf-8')
            self.assertFalse(hold.is_ingress_follow_hold())

            # Manual foreign hold -> False
            (folder / 'hold.block').write_text('{"manual": true}', encoding='utf-8')
            self.assertFalse(hold.is_ingress_follow_hold())

            # Extra key -> False
            (folder / 'hold.block').write_text(json.dumps({'kind': 'claude-ingress-follow-v1', 'token': token, 'extra': 1}), encoding='utf-8')
            self.assertFalse(hold.is_ingress_follow_hold())
        finally:
            shutil.rmtree(folder)

    def test_apply_recovers_ingress_hold_via_services_without_deleting_hold(self):
        events = []

        class FakeHold:
            def __init__(self):
                self.owned = False
                self.ingress = True
                self.exists = True

            def is_ingress_follow_hold(self):
                events.append('check-ingress-hold')
                return self.ingress

            def recover_existing(self):
                events.append('recover-existing')
                if self.exists:
                    raise ndl.LaunchError('foreign_hold')
                return False

            def acquire(self):
                events.append('hold-acquire')
                self.owned = True
                self.exists = True

            def release(self):
                events.append('hold-release')
                self.owned = False
                self.exists = False

            def close_preserving(self):
                self.owned = False

        class FakeMutex:
            acquired = True
            def __enter__(self): return self
            def __exit__(self, *_): pass

        class FakeBackend:
            def __init__(self, ingress_releases=True):
                self.h = FakeHold()
                self.ingress_releases = ingress_releases
            def mutex(self): return FakeMutex()
            def now(self): return 1000.0
            def preflight(self): events.append('preflight'); return None
            def check_cold_inspector_port(self): events.append('check-6665')
            def hold(self): return self.h
            def ensure_services(self):
                events.append('ensure-services')
                if self.ingress_releases:
                    self.h.exists = False
                    self.h.ingress = False
                return {'gate': 1, 'core': 2, 'dns_tcp': 3, 'dns_udp': 3}
            def fresh_exit(self): events.append('fresh-exit'); return '192.0.2.10'
            def verify_host_timezone(self): events.append('verify-tz')
            def launch(self): events.append('launch')
            def await_main(self, startup_hold=None): events.append('await-main'); return dict(TARGET)
            def prepare_native_rtc(self, target, hold): events.append('prepare-rtc')
            def internal_exit_probe(self): events.append('internal-probe'); return '192.0.2.10'
            def reload_main(self, target): events.append('reload-main')
            def wait_real_metadata(self, target):
                events.append('wait-real')
                return {'origin': 'https://claude.ai', 'timeZone': 'America/Denver',
                        'language': 'en-US', 'januaryOffset': 420, 'julyOffset': 360,
                        'epoch': 1000000, 'nonce': NONCE, 'topFrame': True}
            def activate_environment_monitor(self, target, hold):
                events.append('activate-monitor')
                return {'kind': 'native', 'monitor_pid': 700, 'nonce': NONCE, 'lease_seconds': 4.0}
            def confirm_cold_monitor(self, target, expected):
                events.append('confirm-monitor')
                return '192.0.2.10'
            def normal_exit_exact(self, target): events.append('normal-exit'); return True
            def no_main(self): return True
            def publish(self, state): events.append('publish')

        # 1. When ingress_follow.py verifies and releases its own hold, cold start succeeds cleanly!
        res = ndl.apply(FakeBackend(ingress_releases=True))
        self.assertTrue(res['ok'])
        self.assertEqual(res['stage'], 'ready')
        self.assertFalse(res['devtools_kept_attached'])
        self.assertLess(events.index('ensure-services'), events.index('recover-existing'))
        self.assertLess(events.index('verify-tz'), events.index('hold-acquire'))
        self.assertLess(events.index('prepare-rtc'), events.index('hold-release'))
        self.assertLess(events.index('hold-release'), events.index('reload-main'))

        # 2. If ingress_follow.py did NOT release the hold, apply() fails closed!
        events.clear()
        res2 = ndl.apply(FakeBackend(ingress_releases=False))
        self.assertFalse(res2['ok'])
        self.assertEqual(res2['code'], 'foreign_hold')
        self.assertNotIn('launch', events)


class BrowserHeartbeatAndOffsetsTests(unittest.TestCase):
    def test_transient_heartbeat_error_classification(self):
        for mod in (brave_launch, manual_launch):
            for code in ('lease_io_lock_timeout', 'lease_record_sharing_violation',
                         'lease_record_access_denied', 'process_identity_unavailable'):
                self.assertTrue(mod._is_transient_heartbeat_error(leases.LeaseError(code)))
            for code in ('lease_path_invalid', 'lease_record_too_large', 'lease_superseded'):
                self.assertFalse(mod._is_transient_heartbeat_error(leases.LeaseError(code)))
            err32 = OSError('sharing')
            err32.winerror = 32
            self.assertTrue(mod._is_transient_heartbeat_error(err32))
            self.assertFalse(mod._is_transient_heartbeat_error(ValueError('bad')))

    def test_require_profile_unused_handles_empty_cmdline_safely(self):
        for mod in (brave_launch, manual_launch):
            svc = Mock()
            svc.powershell.return_value = {'rows': [{'ProcessId': 999999, 'CommandLine': None}]}
            with patch.object(leases, 'identity', return_value=None):
                mod.require_profile_unused(svc, ROOT)  # Already-exited process skipped cleanly
            with patch.object(leases, 'identity', return_value={'pid': 999999}):
                with self.assertRaises(mod.LaunchFailure):
                    mod.require_profile_unused(svc, ROOT)

    def test_environment_lease_denver_offsets(self):
        now = 1700000000.0
        ts = '2023-11-14T22:13:19.000Z'
        zero_rtc = {k: 0 for k in leases.RTC_COUNT_FIELDS}
        startup = {
            'schema': 1, 'scope': 'initial-about-blank-no-stun-v1', 'checked_at': ts,
            'environment': {
                'timeZone': 'America/Denver', 'locale': 'en-US', 'language': 'en-US',
                'languages': ['en-US', 'en'], 'januaryOffset': 420, 'julyOffset': 360,
            },
            'rtc': {'status': 'complete', 'gatheringComplete': True, 'statsAvailable': True,
                    'events': zero_rtc, 'sdp': zero_rtc, 'stats': zero_rtc},
            'accepted': True,
        }
        record = {
            'kind': 'browser', 'verification_mode': leases.NATIVE_BROWSER_MODE,
            'target': {'pid': 100, 'creation': '01d0000000000000', 'image': 'msedge.exe'},
            'bootstrap_checked_at': leases._suspension_timestamp(ts),
            'startup_runtime_sha256': leases.native_startup_fingerprint(startup),
        }
        val = {
            'schema_version': 1, 'kind': 'browser', 'verification_mode': leases.NATIVE_BROWSER_MODE,
            'environment_scope': leases.NATIVE_BROWSER_SCOPE, 'process_pid': 100,
            'status': 'monitoring', 'error_codes': [], 'activation_complete': True,
            'environment_check_ok': True, 'counts': {'metadata_mismatches': 0},
            'navigation_guard': None, 'suspension_guard': None, 'startup_runtime': startup,
            'startup_runtime_checked_at': ts, 'environment_check_at': ts,
            'controller_heartbeat_checked_at': ts, 'at': ts,
        }
        out = leases.native_browser_source(val, record, now)
        self.assertEqual(out['bootstrap_checked_at'], record['bootstrap_checked_at'])
        # Stale Eastern 300/240 offsets MUST now be rejected!
        bad = copy.deepcopy(val)
        bad['startup_runtime']['environment']['januaryOffset'] = 300
        bad['startup_runtime']['environment']['julyOffset'] = 240
        record['startup_runtime_sha256'] = leases.native_startup_fingerprint(bad['startup_runtime'])
        with self.assertRaisesRegex(leases.LeaseError, 'native_browser_startup_invalid'):
            leases.native_browser_source(bad, record, now)


if __name__ == '__main__':
    unittest.main(verbosity=2)
