import argparse, json, os, threading, socket, selectors, ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import List
from urllib.parse import urlparse

LOG_PATH = 'logs/events.jsonl'
LOG_LOCK = threading.Lock()

def utc_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

def jlog(obj):
    record = {'ts': utc_now(), **obj}
    parent = os.path.dirname(LOG_PATH) or '.'
    with LOG_LOCK:
        os.makedirs(parent, exist_ok=True)
        with open(LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(json.dumps(record, ensure_ascii=False) + '\n')

@dataclass(order=True)
class Rule:
    priority: int
    id: int = field(compare=False, default=0)
    action: str = field(compare=False, default='deny')
    src_ip_cidr: str = field(compare=False, default='0.0.0.0/0')
    dst_ip_cidr: str = field(compare=False, default='0.0.0.0/0')
    src_port: int = field(compare=False, default=0)
    dst_port: int = field(compare=False, default=0)
    proto: str = field(compare=False, default='TCP')
    enabled: bool = field(compare=False, default=True)

    def matches(self, src_ip, dst_ip, src_port, dst_port, proto):
        if not self.enabled:
            return False
        if self.proto.upper() != proto.upper():
            return False
        try:
            if ipaddress.ip_address(src_ip) not in ipaddress.ip_network(self.src_ip_cidr, strict=False):
                return False
            if ipaddress.ip_address(dst_ip) not in ipaddress.ip_network(self.dst_ip_cidr, strict=False):
                return False
        except Exception:
            return False
        if self.src_port and self.src_port != src_port:
            return False
        if self.dst_port and self.dst_port != dst_port:
            return False
        return True

class RuleSet:
    def __init__(self, rules=None):
        self.lock = threading.RLock()
        self.rules: List[Rule] = sorted(rules or [])
        self.next_id = max((r.id for r in self.rules), default=0) + 1

    def replace(self, rules):
        with self.lock:
            self.rules = sorted(rules)
            self.next_id = max((r.id for r in self.rules), default=0) + 1

    def to_dict(self):
        with self.lock:
            return [r.__dict__.copy() for r in self.rules]

    def add(self, r: Rule):
        with self.lock:
            for x in self.rules:
                if (x.src_ip_cidr, x.dst_ip_cidr, x.src_port, x.dst_port, x.proto.lower(), x.priority) == (
                    r.src_ip_cidr, r.dst_ip_cidr, r.src_port, r.dst_port, r.proto.lower(), r.priority
                ):
                    if x.action == r.action:
                        return {'warning': 'duplicate_rule', 'existing_id': x.id}
                    return {'warning': 'conflict_same_specificity', 'existing_id': x.id}
            r.id = self.next_id
            self.next_id += 1
            self.rules.append(r)
            self.rules.sort()
            return {'id': r.id}

    def remove(self, rid: int):
        with self.lock:
            before = len(self.rules)
            self.rules = [r for r in self.rules if r.id != rid]
            return len(self.rules) < before

    def update(self, rid: int, **kw):
        with self.lock:
            for r in self.rules:
                if r.id == rid:
                    for k, v in kw.items():
                        if k != 'id' and hasattr(r, k):
                            setattr(r, k, v)
                    self.rules.sort()
                    return True
            return False

    def decide(self, src_ip, dst_ip, src_port, dst_port, proto):
        with self.lock:
            for r in self.rules:
                if r.matches(src_ip, dst_ip, src_port, dst_port, proto):
                    return r.action, r.id, 'matched_rule'
            return 'allow', 0, 'implicit_allow'

def tcp_proxy(listen_host, listen_port, target_host, target_port, ruleset: RuleSet):
    sel = selectors.DefaultSelector()
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((listen_host, listen_port))
    ls.listen(128)
    ls.setblocking(False)
    sel.register(ls, selectors.EVENT_READ)

    def accept(sock):
        conn, addr = sock.accept()
        conn.setblocking(False)
        src_ip, src_port = addr[0], addr[1]
        dst_ip = socket.gethostbyname(target_host)
        action, rid, reason = ruleset.decide(src_ip, dst_ip, src_port, target_port, 'TCP')
        jlog({
            'event': 'tcp.connect', 'proto': 'TCP',
            'src': [src_ip, src_port], 'dst': [dst_ip, target_port],
            'listen_port': listen_port, 'action': action,
            'rule_id': rid, 'reason': reason,
        })
        if action != 'allow':
            conn.close()
            return
        try:
            upstream = socket.create_connection((target_host, target_port), timeout=5)
            upstream.setblocking(False)
        except Exception as e:
            jlog({'event': 'tcp.error', 'proto': 'TCP', 'src': [src_ip, src_port],
                  'dst': [target_host, target_port], 'err': str(e)})
            conn.close()
            return
        sel.register(conn, selectors.EVENT_READ, data=upstream)
        sel.register(upstream, selectors.EVENT_READ, data=conn)

    def forward(src, dst):
        try:
            data = src.recv(4096)
            if not data:
                sel.unregister(src); sel.unregister(dst)
                src.close(); dst.close()
                return
            dst.sendall(data)
        except Exception:
            for s in (src, dst):
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                s.close()

    while True:
        for key, _ in sel.select(timeout=1):
            if key.fileobj is ls:
                accept(ls)
            else:
                forward(key.fileobj, key.data)

def udp_proxy(listen_host, listen_port, target_host, target_port, ruleset: RuleSet):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((listen_host, listen_port))
    while True:
        data, addr = sock.recvfrom(65535)
        src_ip, src_port = addr
        dst_ip = socket.gethostbyname(target_host)
        action, rid, reason = ruleset.decide(src_ip, dst_ip, src_port, target_port, 'UDP')
        jlog({
            'event': 'udp.packet', 'proto': 'UDP', 'bytes': len(data),
            'src': [src_ip, src_port], 'dst': [dst_ip, target_port],
            'listen_port': listen_port, 'action': action,
            'rule_id': rid, 'reason': reason,
        })
        if action != 'allow':
            continue
        try:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.settimeout(2)
            upstream.sendto(data, (dst_ip, target_port))
            try:
                resp, _ = upstream.recvfrom(65535)
                sock.sendto(resp, addr)
            except socket.timeout:
                pass
            upstream.close()
        except Exception as e:
            jlog({'event': 'udp.error', 'proto': 'UDP', 'err': str(e)})

class Admin(BaseHTTPRequestHandler):
    def _json(self, code, payload):
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(payload, ensure_ascii=False).encode())

    def do_GET(self):
        path = urlparse(self.path).path
        if path == '/rules':
            self._json(200, rules.ruleset.to_dict())
        else:
            self._json(404, {'error': 'not_found'})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == '/rules':
            ln = int(self.headers.get('Content-Length', '0'))
            try:
                body = json.loads(self.rfile.read(ln) or b'{}')
                r = Rule(
                    priority=int(body.get('priority', 100)),
                    action=body.get('action', 'deny'),
                    src_ip_cidr=body.get('src_ip_cidr', '0.0.0.0/0'),
                    dst_ip_cidr=body.get('dst_ip_cidr', '0.0.0.0/0'),
                    src_port=int(body.get('src_port', 0)),
                    dst_port=int(body.get('dst_port', 0)),
                    proto=body.get('proto', 'TCP'),
                    enabled=bool(body.get('enabled', True)),
                )
            except Exception as e:
                return self._json(400, {'error': 'bad_rule', 'detail': str(e)})
            res = rules.ruleset.add(r)
            if 'warning' in res:
                jlog({'event': 'admin.conflict', 'detail': res, 'rule': body})
                self._json(409, res)
            else:
                jlog({'event': 'admin.rule_added', 'rule_id': res['id'], 'rule': r.__dict__})
                self._json(201, res)
        elif path == '/reload':
            rules.load()
            jlog({'event': 'admin.reload', 'rules_count': len(rules.ruleset.to_dict())})
            self._json(200, {'ok': True, 'rules_count': len(rules.ruleset.to_dict())})
        else:
            self._json(404, {'error': 'not_found'})

    def do_PATCH(self):
        path = urlparse(self.path).path
        if path.startswith('/rules/'):
            try:
                rid = int(path.split('/')[-1])
                ln = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(ln) or b'{}')
            except Exception as e:
                return self._json(400, {'error': 'bad_request', 'detail': str(e)})
            ok = rules.ruleset.update(rid, **body)
            if ok:
                jlog({'event': 'admin.rule_updated', 'rule_id': rid, 'changes': body})
            self._json(200 if ok else 404, {'ok': ok})
        else:
            self._json(404, {'error': 'not_found'})

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path.startswith('/rules/'):
            try:
                rid = int(path.split('/')[-1])
            except ValueError:
                return self._json(400, {'error': 'bad_id'})
            ok = rules.ruleset.remove(rid)
            if ok:
                jlog({'event': 'admin.rule_deleted', 'rule_id': rid})
            self._json(200 if ok else 404, {'ok': ok})
        else:
            self._json(404, {'error': 'not_found'})

class RuleManager:
    def __init__(self, path):
        self.path = path
        self.ruleset = RuleSet([])
        self.services = []
        self.admin_cfg = {'host': '127.0.0.1', 'port': 8081}
        self.load()

    def load(self):
        with open(self.path, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
        global LOG_PATH
        LOG_PATH = cfg.get('logging', {}).get('path', LOG_PATH)
        self.admin_cfg = cfg.get('admin', self.admin_cfg)
        base_rules = [
            Rule(
                priority=r.get('priority', 100), id=r.get('id', 0),
                action=r.get('action', 'deny'),
                src_ip_cidr=r.get('src_ip_cidr', '0.0.0.0/0'),
                dst_ip_cidr=r.get('dst_ip_cidr', '0.0.0.0/0'),
                src_port=r.get('src_port', 0), dst_port=r.get('dst_port', 0),
                proto=r.get('proto', 'TCP'), enabled=r.get('enabled', True),
            )
            for r in cfg.get('rules', [])
        ]
        self.ruleset.replace(base_rules)
        if not self.services:
            self.services = cfg.get('services', [])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', default='config.json')
    args = ap.parse_args()
    global rules
    rules = RuleManager(args.config)

    admin = HTTPServer((rules.admin_cfg['host'], rules.admin_cfg['port']), Admin)
    threading.Thread(target=admin.serve_forever, daemon=True).start()

    for s in rules.services:
        target = tcp_proxy if s.get('proto') == 'TCP' else udp_proxy
        threading.Thread(
            target=target,
            args=(s['listen_host'], s['listen_port'], s['target_host'], s['target_port'], rules.ruleset),
            daemon=True,
        ).start()

    jlog({'event': 'firewall.started', 'pid': os.getpid(), 'services': len(rules.services)})
    print(f"Admin API http://{rules.admin_cfg['host']}:{rules.admin_cfg['port']} | Services: {rules.services}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        jlog({'event': 'firewall.stopped', 'pid': os.getpid()})
        print('\nFirewall stopped', flush=True)

if __name__ == '__main__':
    main()
