"""Convert Xray's legacy outbound settings only. Never edit the original file."""
import json
import os
import re
import sys


class Invalid(Exception):
    pass


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise Invalid('duplicate JSON key')
    return obj


def one(items, name):
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise Invalid('expected exactly one ' + name)
    return items[0].copy()


# Old and new cores both support these fields. Never guess which peer to keep.
ACCOUNT = {
    'vless': {'id', 'encryption', 'flow', 'level', 'email', 'seed'},
    'vmess': {'id', 'security', 'level', 'email', 'experiments'},
    'http': {'user', 'pass', 'level', 'email'},
    'socks': {'user', 'pass', 'level', 'email'},
}
SERVER = {'trojan': {'password', 'level', 'email'},
          'shadowsocks': {'method', 'password', 'level', 'email'}}


def flatten(outbound):
    proto = outbound.get('protocol', '').lower()
    settings = outbound.get('settings') or {}
    if not isinstance(settings, dict):
        raise Invalid('invalid outbound settings')
    if not {'vnext', 'servers'}.intersection(settings):
        return False
    if proto not in ACCOUNT and proto not in SERVER:
        raise Invalid('unsupported legacy outbound')
    key = 'vnext' if proto in ('vmess', 'vless') else 'servers'
    allowed = {key, 'headers'} if proto == 'http' else {key}
    if key not in settings or settings.keys() - allowed:
        raise Invalid('mixed or unknown settings')
    peer = one(settings[key], 'server')
    if not isinstance(peer.get('address'), str) or not peer['address'].strip() or \
            type(peer.get('port')) is not int or not 1 <= peer['port'] <= 65535:
        raise Invalid('invalid server address or port')
    users = peer.pop('users', []) if proto in ACCOUNT else []
    if peer.keys() - {'address', 'port'} - SERVER.get(proto, set()):
        raise Invalid('unknown server fields')
    if key == 'vnext' or users != []:
        user = one(users, 'user')
        if proto == 'vmess' and user.get('alterId') == 0:
            del user['alterId']  # the only legacy value emitted by XKIT
        if user.keys() - ACCOUNT[proto]:
            raise Invalid('unknown user fields')
        peer.update(user)
    if 'headers' in settings:
        peer['headers'] = settings['headers']
    for field in peer.keys() - {'address', 'port', 'headers', 'level'}:
        if not isinstance(peer[field], str):
            raise Invalid('invalid account field')
    if 'level' in peer and (type(peer['level']) is not int or peer['level'] < 0):
        raise Invalid('invalid user level')
    if proto in SERVER and not peer.get('password'):
        raise Invalid('missing password')
    if proto == 'shadowsocks' and not peer.get('method'):
        raise Invalid('missing method')
    if key == 'vnext' and not peer.get('id'):
        raise Invalid('missing user id')
    if users and key == 'servers' and not peer.get('user'):
        raise Invalid('missing proxy user')
    outbound['settings'] = peer
    return True


def convert(src, dst):
    with open(src, 'rb') as f:
        original = f.read(128 * 1024 * 1024 + 1)
    if len(original) > 128 * 1024 * 1024:
        raise Invalid('config too large')
    config = json.loads(original, object_pairs_hook=unique)
    if not isinstance(config, dict) or not isinstance(config.get('outbounds', []), list):
        raise Invalid('invalid Xray config')
    changed = False
    for i, out in enumerate(config.get('outbounds', [])):
        if not isinstance(out, dict):
            raise Invalid('invalid outbound')
        try:
            if (out.get('mux') or {}).get('enabled'):
                raise Invalid('legacy mux requires manual migration')
            if flatten(out):
                changed = True
        except Invalid as exc:
            tag = out.get('tag')
            label = tag if isinstance(tag, str) and re.fullmatch(r'[A-Za-z0-9._:-]{1,80}', tag) else str(i)
            raise Invalid('outbound ' + label + ': ' + str(exc)) from None
    data = (json.dumps(config, allow_nan=False, separators=(',', ':')) + '\n').encode() if changed else original
    with os.fdopen(os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


try:
    convert(*sys.argv[1:])
except Invalid as exc:
    sys.exit('Xray: ' + str(exc))
except (OSError, ValueError, TypeError, RecursionError, AttributeError):
    sys.exit('Xray: cannot convert config safely')
