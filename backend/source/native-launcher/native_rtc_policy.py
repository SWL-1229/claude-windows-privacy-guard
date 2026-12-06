"""Owned official Node-inspector bootstrap and native Electron policy proof.

No command-line inspect switches, signed bundle changes, page API replacement,
authentication reads, network fallback, or persistent debugging endpoint.
"""
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import time
from urllib.parse import urlsplit

LOADED_MODULE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
POLICY = 'disable_non_proxied_udp'
INSPECTOR_PORT = 6665
EXPECTED_ELECTRON = '45.6.1'
EXPECTED_ORIGIN = 'https://claude.ai'
EXPECTED_TIMEZONE = 'America/Denver'
EXPECTED_LANGUAGE = 'en-US'
EXPECTED_JAN_OFFSET = 420
EXPECTED_JUL_OFFSET = 360
FIELDS = {
    'schema', 'kind', 'pid', 'creation', 'nonce', 'sourceSha256', 'ok', 'policy',
    'webContents', 'claudeWebContents', 'pageMetadata', 'pagePolls', 'pageErrors',
    'listenerAttached', 'failures', 'writes', 'writeFailures', 'epoch',
}
PAGE_METADATA_FIELDS = {
    'nonce', 'origin', 'topFrame', 'timeZone', 'language',
    'januaryOffset', 'julyOffset', 'epoch',
}
TRANSIENT_READ_CODES = frozenset((
    'lease_record_sharing_violation',
    'lease_record_access_denied',
    'lease_io_lock_timeout',
))


def bound_runtime_script(script_bytes, root, leases):
    """Bind the sole output literal to this physical deployment, not an author path."""
    folder = leases.physical(Path(root) / 'native-launcher', root)
    output = leases.physical(folder / 'native-rtc-runtime.json', root, missing=True)
    text = script_bytes.decode('utf-8', 'strict')
    token = '__CLAUDE_GUARD_RTC_OUTPUT__'
    if text.count(token) != 1:
        raise ValueError('native_rtc_output_template_invalid')
    return text.replace(token, json.dumps(str(output), ensure_ascii=True)), str(output)


def diagnostic(root, phase, error=None):
    """Best-effort account-free trace only; never read for network admission."""
    try:
        value = {'schema': 1, 'diagnostic_only': True, 'phase': phase, 'at': time.time()}
        if error is not None:
            code = str(getattr(error, 'code', '') or error)
            value['error'] = code if re.fullmatch('[a-z][a-z0-9_]{0,95}', code) else type(error).__name__
            frames = []
            trace = error.__traceback__
            while trace:
                frame = trace.tb_frame
                if Path(frame.f_code.co_filename).name in ('native_rtc_policy.py', 'native_desktop_launch.py'):
                    frames.append({'file': Path(frame.f_code.co_filename).name, 'line': trace.tb_lineno, 'function': frame.f_code.co_name})
                trace = trace.tb_next
            value['frames'] = frames[-6:]
        target = Path(root) / 'native-launcher/native-rtc-diagnostic.json'
        temp = target.with_suffix('.diagnostic-' + secrets.token_hex(5) + '.tmp')
        try:
            with temp.open('x', encoding='utf8') as handle:
                json.dump(value, handle)
            os.replace(temp, target)
        finally:
            if temp.exists():
                temp.unlink()
    except Exception:
        pass


def pins(root, leases):
    folder = Path(root) / 'native-launcher'
    manifest = leases.read_json(folder / 'native-rtc-manifest.json', root)
    if (set(manifest) != {'schema', 'runtime_sha256', 'module_sha256'} or
            type(manifest['schema']) is not int or manifest['schema'] != 1):
        raise leases.LeaseError('native_rtc_manifest_invalid')
    for key, name in (('runtime_sha256', 'native_rtc_runtime.js'), ('module_sha256', 'native_rtc_policy.py')):
        value = manifest[key]
        path = leases.physical(folder / name, root)
        if (type(value) is not str or not re.fullmatch('[0-9a-f]{64}', value) or
                path.stat().st_size > 131072 or hashlib.sha256(path.read_bytes()).hexdigest() != value or
                (key == 'module_sha256' and value != LOADED_MODULE_SHA256)):
            raise leases.LeaseError('native_rtc_source_changed')
    return manifest


def validate_value(value, target, nonce, source, now):
    if (type(value) is not dict or set(value) != FIELDS or
            type(value['schema']) is not int or value['schema'] != 1 or
            value['kind'] != 'native-electron-rtc-policy-v1' or value['ok'] is not True or
            type(value['pid']) is not int or value['pid'] != target['pid'] or
            value['creation'] != target['creation'] or value['nonce'] != nonce or
            not re.fullmatch('[0-9a-f]{32}', nonce) or value['sourceSha256'] != source or
            value['policy'] != POLICY or value['listenerAttached'] is not True or
            type(value['failures']) is not int or value['failures'] != 0 or
            any(type(value[k]) is not int or value[k] < 0 for k in ('writes', 'writeFailures', 'pagePolls', 'pageErrors')) or
            type(value['epoch']) not in (int, float) or not math.isfinite(value['epoch']) or
            not 0 <= now - value['epoch'] / 1000 <= 4):
        raise ValueError('native_rtc_proof_invalid')
    rows = value['webContents']
    if (type(rows) is not list or not 1 <= len(rows) <= 256 or
            any(type(v) is not dict or set(v) != {'id', 'policy'} or type(v['id']) is not int or
                not 0 < v['id'] < 2**31 or v['policy'] != POLICY for v in rows) or
            len({v['id'] for v in rows}) != len(rows)):
        raise ValueError('native_rtc_contents_invalid')
    row_ids = {v['id'] for v in rows}
    claude_ids = value['claudeWebContents']
    if (type(claude_ids) is not list or len(claude_ids) > 256 or
            any(type(cid) is not int or cid not in row_ids for cid in claude_ids) or
            len(set(claude_ids)) != len(claude_ids)):
        raise ValueError('native_rtc_claude_contents_invalid')
    claude_id_set = set(claude_ids)
    page_items = value['pageMetadata']
    if type(page_items) is not list or len(page_items) > len(claude_ids):
        raise ValueError('native_rtc_page_metadata_invalid')
    seen_page_ids = set()
    for item in page_items:
        if (type(item) is not dict or set(item) != {'id', 'metadata'} or
                type(item['id']) is not int or item['id'] not in claude_id_set or
                item['id'] in seen_page_ids):
            raise ValueError('native_rtc_page_metadata_invalid')
        seen_page_ids.add(item['id'])
        meta = item['metadata']
        if (type(meta) is not dict or set(meta) != PAGE_METADATA_FIELDS or
                meta['nonce'] != nonce or
                type(meta['origin']) is not str or len(meta['origin']) > 128 or
                type(meta['topFrame']) is not bool or
                type(meta['timeZone']) is not str or len(meta['timeZone']) > 128 or
                type(meta['language']) is not str or len(meta['language']) > 64 or
                type(meta['januaryOffset']) is not int or
                type(meta['julyOffset']) is not int or
                type(meta['epoch']) not in (int, float) or not math.isfinite(meta['epoch'])):
            raise ValueError('native_rtc_page_metadata_invalid')
    return value['epoch'] / 1000


def validate_environment(value, target, nonce, source, now, *, allow_offline_origin=False):
    rtc_epoch = validate_value(value, target, nonce, source, now)
    claude_ids = value['claudeWebContents']
    page_items = value['pageMetadata']
    if not claude_ids or len(page_items) != len(claude_ids):
        raise ValueError('native_page_metadata_missing')
    if {item['id'] for item in page_items} != set(claude_ids):
        raise ValueError('native_page_metadata_incomplete')
    permitted_origins = {EXPECTED_ORIGIN, 'null'} if allow_offline_origin else {EXPECTED_ORIGIN}
    min_page_epoch = None
    latest_meta = None
    latest_epoch = -1.0
    for item in page_items:
        meta = item['metadata']
        if meta['origin'] not in permitted_origins:
            raise ValueError('native_page_origin_invalid')
        if meta['topFrame'] is not True:
            raise ValueError('native_page_frame_invalid')
        if meta['timeZone'] != EXPECTED_TIMEZONE:
            raise ValueError('native_page_timezone_invalid')
        if meta['language'] != EXPECTED_LANGUAGE:
            raise ValueError('native_page_language_invalid')
        if meta['januaryOffset'] != EXPECTED_JAN_OFFSET or meta['julyOffset'] != EXPECTED_JUL_OFFSET:
            raise ValueError('native_page_offsets_invalid')
        page_epoch = meta['epoch'] / 1000
        if not 0 <= now - page_epoch <= 4:
            raise ValueError('native_page_metadata_expired')
        if min_page_epoch is None or page_epoch < min_page_epoch:
            min_page_epoch = page_epoch
        if page_epoch > latest_epoch:
            latest_epoch = page_epoch
            latest_meta = {
                'nonce': meta['nonce'],
                'origin': meta['origin'],
                'topFrame': True,
                'timeZone': meta['timeZone'],
                'language': meta['language'],
                'januaryOffset': meta['januaryOffset'],
                'julyOffset': meta['julyOffset'],
                'epoch': meta['epoch'],
            }
    return {
        'checked_at': min(min_page_epoch, rtc_epoch),
        'rtc_epoch': rtc_epoch,
        'page_epoch': min_page_epoch,
        'environment': latest_meta,
    }


def _read_runtime_json(root, leases):
    path = Path(root) / 'native-launcher/native-rtc-runtime.json'
    for attempt in range(3):
        try:
            return leases.read_json(path, root)
        except leases.LeaseError as error:
            if str(error) not in TRANSIENT_READ_CODES or attempt == 2:
                raise
            time.sleep(0.005 * (attempt + 1))


def verify(root, target, nonce, leases, now=None):
    manifest = pins(root, leases)
    if not leases.same_identity(target, leases.identity(target['pid'])):
        raise leases.LeaseError('native_rtc_identity_changed')
    value = _read_runtime_json(root, leases)
    try:
        return validate_value(value, target, nonce, manifest['runtime_sha256'], time.time() if now is None else now)
    except Exception as error:
        diagnostic(root, 'verify-current-proof', error)
        raise leases.LeaseError('native_rtc_proof_not_verified') from None


def verify_environment(root, target, nonce, leases, now=None, *, allow_offline_origin=False):
    manifest = pins(root, leases)
    if not leases.same_identity(target, leases.identity(target['pid'])):
        raise leases.LeaseError('native_rtc_identity_changed')
    value = _read_runtime_json(root, leases)
    try:
        return validate_environment(
            value, target, nonce, manifest['runtime_sha256'],
            time.time() if now is None else now,
            allow_offline_origin=allow_offline_origin,
        )
    except Exception as error:
        diagnostic(root, 'verify-current-environment', error)
        raise leases.LeaseError('native_environment_not_verified') from None


class LocalInspector:
    """Bounded RFC6455 client for one exact local, OS-owner-verified endpoint."""
    def __init__(self, path, timeout=4):
        self.timeout = float(timeout)
        if not 0 < self.timeout <= 4:
            raise ValueError('inspector_budget_invalid')
        self.deadline = time.monotonic() + self.timeout
        self.socket = socket.create_connection(('127.0.0.1', INSPECTOR_PORT), self.timeout)
        try:
            self._handshake(path)
        except BaseException:
            self.socket.close()
            raise

    def _handshake(self, path):
        key = base64.b64encode(secrets.token_bytes(16)).decode('ascii')
        request = (f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{INSPECTOR_PORT}\r\nUpgrade: websocket\r\n'
                   f'Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n')
        self.budget()
        self.socket.sendall(request.encode('ascii'))
        data = b''
        while not data.endswith(b'\r\n\r\n'):
            data += self.exact(1)
            if len(data) > 8192:
                raise ValueError('inspector_handshake_large')
        lines = data.decode('ascii').split('\r\n')
        headers = dict((a.strip().lower(), b.strip()) for a, b in
                       (line.split(':', 1) for line in lines[1:] if ':' in line))
        expected = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        if not lines[0].startswith('HTTP/1.1 101 ') or headers.get('sec-websocket-accept') != expected:
            raise ValueError('inspector_handshake_invalid')
        self.sequence = 0

    def budget(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('inspector_deadline')
        self.socket.settimeout(remaining)

    def exact(self, n):
        result = b''
        while len(result) < n:
            self.budget()
            value = self.socket.recv(n - len(result))
            if not value:
                raise ValueError('inspector_eof')
            result += value
        return result

    def send(self, value, opcode=1):
        data = json.dumps(value, separators=(',', ':')).encode() if opcode == 1 else value
        mask = secrets.token_bytes(4)
        n = len(data)
        prefix = bytes([0x80 | opcode, 0x80 | n]) if n < 126 else bytes([0x80 | opcode, 0xfe]) + struct.pack('!H', n) if n < 65536 else bytes([0x80 | opcode, 0xff]) + struct.pack('!Q', n)
        self.budget()
        self.socket.sendall(prefix + mask + bytes(v ^ mask[i % 4] for i, v in enumerate(data)))

    def receive(self):
        a, b = self.exact(2)
        n = b & 127
        if b & 128 or a & 0x70:
            raise ValueError('inspector_frame_invalid')
        if n == 126:
            n = struct.unpack('!H', self.exact(2))[0]
        elif n == 127:
            n = struct.unpack('!Q', self.exact(8))[0]
        if n > 131072:
            raise ValueError('inspector_frame_large')
        value = self.exact(n)
        opcode = a & 15
        if opcode == 9:
            self.send(value, 10)
            return None
        if opcode != 1 or not a & 128:
            raise ValueError('inspector_non_text_response')
        return json.loads(value)

    def evaluate(self, expression):
        self.deadline = time.monotonic() + self.timeout
        self.sequence += 1
        self.send({'id': self.sequence, 'method': 'Runtime.evaluate', 'params': {
            'expression': expression, 'returnByValue': True, 'awaitPromise': True}})
        for _ in range(32):
            value = self.receive()
            if value is None or value.get('id') != self.sequence:
                continue
            if ('error' in value or value.get('result', {}).get('exceptionDetails') or
                    'value' not in value.get('result', {}).get('result', {})):
                raise ValueError('native_rtc_evaluation_failed')
            return value['result']['result']['value']
        raise ValueError('native_rtc_response_missing')

    def close(self):
        self.socket.close()


def inspector_inventory():
    """One fixed owned-inspector HTTP request with a four-second total budget.

    Node's inventory has a Content-Length. Unknown or ambiguous framing is
    rejected instead of allowing HTTPResponse's per-read timeout to extend the
    lifetime of the temporary debugger endpoint.
    """
    deadline = time.monotonic() + 4
    connection = socket.create_connection(('127.0.0.1', INSPECTOR_PORT), 4)

    def budget():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('inspector_inventory_deadline')
        connection.settimeout(remaining)

    def exact(length):
        data = b''
        while len(data) < length:
            budget()
            part = connection.recv(length - len(data))
            if not part:
                raise ValueError('inspector_inventory_eof')
            data += part
        return data

    try:
        budget()
        connection.sendall(f'GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:{INSPECTOR_PORT}\r\nConnection: close\r\n\r\n'.encode('ascii'))
        header = b''
        while not header.endswith(b'\r\n\r\n'):
            header += exact(1)
            if len(header) > 8192:
                raise ValueError('inspector_inventory_header_large')
        lines = header[:-4].decode('ascii', 'strict').split('\r\n')
        if not re.fullmatch(r'HTTP/1\.[01] 200(?: [^\r\n]*)?', lines[0]):
            raise ValueError('inspector_inventory_status')
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(':')
            if (not sep or not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", name) or
                    name.lower() in headers or any(ord(c) < 32 and c != '\t' for c in value)):
                raise ValueError('inspector_inventory_header_invalid')
            headers[name.lower()] = value.strip()
        length = headers.get('content-length', '')
        if ('transfer-encoding' in headers or not re.fullmatch('[0-9]{1,5}', length) or
                not 1 <= int(length) <= 65536):
            raise ValueError('inspector_inventory_framing_invalid')
        return json.loads(exact(int(length)))
    finally:
        connection.close()


def _expected_electron_version(target):
    """Derive exact Electron version from the verified signed Claude.exe binary.

    Requires strictly one unique `Electron/<major>.<minor>.<patch>` marker inside
    the already WFP/package-verified executable; falls back to EXPECTED_ELECTRON
    only when target['image'] is absent (offline unit tests).
    """
    image = target.get('image') if isinstance(target, dict) else None
    if isinstance(image, str) and image:
        path = Path(image)
        if path.is_file():
            if path.lstat().st_file_attributes & 0x400:
                raise ValueError('inspector_process_invalid')
            found = set(re.findall(rb'Electron/([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})', path.read_bytes()))
            if len(found) != 1:
                raise ValueError('inspector_process_invalid')
            return next(iter(found)).decode('ascii')
    return EXPECTED_ELECTRON


def _install(root, target, nonce, leases, owner_check):
    """Caller owns the startup network hold and enabled the official UI menu."""
    diagnostic(root, 'pin-and-inspector-inventory')
    manifest = pins(root, leases)
    if type(nonce) is not str or not re.fullmatch('[0-9a-f]{32}', nonce):
        raise ValueError('bad_nonce')
    owner_check(target)
    rows = inspector_inventory()
    if type(rows) is not list or len(rows) != 1 or rows[0].get('type') != 'node':
        raise ValueError('inspector_target_invalid')
    u = urlsplit(rows[0].get('webSocketDebuggerUrl', ''))
    if (u.scheme != 'ws' or u.hostname != '127.0.0.1' or u.port != INSPECTOR_PORT or u.username or
            u.password or u.query or u.fragment or not re.fullmatch('/[0-9a-f-]{36}', u.path)):
        raise ValueError('inspector_url_invalid')
    owner_check(target)
    expected_electron = _expected_electron_version(target)
    client = LocalInspector(u.path)
    try:
        diagnostic(root, 'inspector-metadata')
        meta = client.evaluate('({pid:process.pid,electron:process.versions.electron})')
        if meta != {'pid': target['pid'], 'electron': expected_electron}:
            raise ValueError('inspector_process_invalid')
        owner_check(target)
        script_bytes = (Path(root) / 'native-launcher/native_rtc_runtime.js').read_bytes()
        if hashlib.sha256(script_bytes).hexdigest() != manifest['runtime_sha256']:
            raise ValueError('native_rtc_source_changed')
        script, output = bound_runtime_script(script_bytes, root, leases)
        config = {
            'pid': target['pid'], 'creation': target['creation'], 'nonce': nonce,
            'sourceSha256': manifest['runtime_sha256'],
            'output': output,
        }
        diagnostic(root, 'install-native-policy')
        value = client.evaluate(script + '(' + json.dumps(config, separators=(',', ':')) + ')')
        diagnostic(root, 'validate-native-policy')
        validate_value(value, target, nonce, manifest['runtime_sha256'], time.time())
        diagnostic(root, 'native-policy-verified')
        return value
    finally:
        # Only our just-verified owned main process receives this fixed close.
        try:
            diagnostic(root, 'close-owned-inspector')
            owner_check(target)
            client.evaluate('(()=>{if(process.pid!==' + str(target['pid']) +
                            ')throw Error("identity");setTimeout(()=>process.mainModule.require("node:inspector").close(),100);return true;})()')
        finally:
            client.close()


def install(root, target, nonce, leases, owner_check, close_inspector):
    """The caller supplies a pinned, owned-official-menu cleanup fallback.

    Cleanup runs even if inventory, hashes or WebSocket handshaking fail. It
    must first wait for normal close, then act only on this same owned endpoint;
    unrelated processes, ports and user-owned inspector sessions are preserved.
    """
    if not callable(close_inspector):
        raise ValueError('native_rtc_cleanup_required')
    try:
        result = _install(root, target, nonce, leases, owner_check)
    except Exception as error:
        diagnostic(root, 'install-failed', error)
        raise
    finally:
        close_inspector()
    diagnostic(root, 'installer-complete')
    return result
