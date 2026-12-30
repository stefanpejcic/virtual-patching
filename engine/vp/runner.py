#!/usr/bin/env python3
"""Test one CVE case end to end in the disposable WP + Coraza environment.

Flow for each case:
  1. install the vulnerable plugin version, run setup
  2. prove the exploit works with no WAF (direct port)      -> else: cannot-reproduce
  3. CRS-gate: send the attack through CRS only (no candidate rule)
       blocked  -> verdict "crs-covered", record the CRS rule ids, stop
  4. load the candidate rule, require attack blocked + legit passed, and the everyday WordPress and WooCommerce
     requests in NORMAL passed (a rule must not touch anything but its own plugin)
  5. install the fixed version, require the exploit no longer works
  -> verdict "rule-verified" (write the rule) or a reason it was skipped

Reads a case JSON (see cases/*.json); never scans or contacts customer sites.
`runner.py --normal <rules.conf>` only checks a rule file (e.g. rules/wordpress.conf) against NORMAL on the clean site.
"""
import json, os, re, shlex, subprocess, sys, time, urllib.parse
from concurrent.futures import ThreadPoolExecutor

HOME = os.path.expanduser('~')
T = os.path.join(HOME, 'vp', 'testenv', 'testenv.sh')
AUDIT = os.path.join(HOME, 'vp', 'testenv', 'log', 'audit.log')
PORTS = {'VP_WAF_PORT': '18080', 'VP_DIRECT_PORT': '18090'}
if os.path.exists(os.path.join(HOME, 'vp', 'testenv', 'ports.env')):   # see testenv.sh
    PORTS.update(re.findall(r'^(VP_\w+_PORT)=(\d+)', open(os.path.join(HOME, 'vp', 'testenv', 'ports.env')).read(), re.M))
DIRECT = 'http://127.0.0.1:' + PORTS['VP_DIRECT_PORT']
WAF = 'http://127.0.0.1:' + PORTS['VP_WAF_PORT']
HOST = 'wp.test'


def sh(*args, check=True):
    r = subprocess.run(args, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(' '.join(args) + '\n' + r.stdout + r.stderr)
    return r.stdout.strip()


def tool(*args):
    return sh(T, *args)


def wp(*args):
    return tool('wp', *args)


AUTH = os.path.join(HOME, 'vp', 'bin', 'auth')
NONCE_RE = re.compile(r'\{NONCE(?::([^}]+))?\}')
UA = 'Mozilla/5.0 (Windows NT 10.0) Chrome/120'


def session(role, actions):
    """Cookie header + nonces for role ('anon' = logged out), via ~/vp/bin/auth."""
    return json.loads(sh(AUTH, role or 'anon', *sorted(actions)))


def walk(x, fn):
    """Apply fn to every string inside x (dict/list/str), returning a copy."""
    if isinstance(x, str):
        return fn(x)
    if isinstance(x, dict):
        return {k: walk(v, fn) for k, v in x.items()}
    if isinstance(x, list):
        return [walk(v, fn) for v in x]
    return x


def request_args(base, case, which, payload):
    """curl args for the 'attack' or 'legit' request of a case.

    Request fields: method (GET), path, query {}, params {} (GET: query string; other methods: form body),
    json {} (JSON body), raw "..." (raw body), files {field: {filename, content, type}} (multipart, with
    params as form fields), headers {}, auth "<role>" (default: the case-level "auth", else logged out).
    Placeholders in any string: {PAYLOAD}, {NONCE} (wp_rest) and {NONCE:<action>}.
    """
    req = case[which]
    role = req.get('auth', case.get('auth')) or 'anon'
    req = walk(req, lambda s: s.replace('{PAYLOAD}', payload) if payload is not None else s)
    actions = set()
    walk(req, lambda s: actions.update(m.group(1) or 'wp_rest' for m in NONCE_RE.finditer(s)) or s)
    sess = session(role, actions) if (role != 'anon' or actions) else {'cookie': '', 'nonces': {}}
    req = walk(req, lambda s: NONCE_RE.sub(lambda m: sess['nonces'][m.group(1) or 'wp_rest'], s))

    method = req.get('method', 'GET').upper()
    query = dict(req.get('query', {}))
    params = dict(req.get('params', {}))
    if method == 'GET':
        query.update(params)
        params = {}
    url = base + req['path']
    if query:
        url += ('&' if '?' in url else '?') + urllib.parse.urlencode(query)
    args = ['curl', '-s', '-A', UA, '-H', f'Host: {HOST}', '--max-time', '60', '-X', method]
    for k, v in req.get('headers', {}).items():
        if k.lower() not in ('host', 'cookie'):   # the cookie is added below, together with the login
            args += ['-H', f'{k}: {v}']
    cookie = '; '.join(c for c in [sess.get('cookie', ''), req.get('headers', {}).get('Cookie', '')] if c)
    if cookie:
        args += ['-H', f'Cookie: {cookie}']
    tmpfiles = []
    if 'files' in req:
        for k, v in params.items():
            args += ['--form-string', f'{k}={v}']
        for field, f in req['files'].items():
            tp = os.path.join(HOME, 'vp', 'work', f'upload-{os.getpid()}-{len(tmpfiles)}')
            open(tp, 'w').write(f.get('content', ''))
            tmpfiles.append(tp)
            spec = f'{field}=@{tp};filename={f.get("filename", "upload.txt")}'
            if f.get('type'):
                spec += f';type={f["type"]}'
            args += ['--form', spec]
    elif 'json' in req:
        args += ['-H', 'Content-Type: application/json', '--data-raw', json.dumps(req['json'])]
    elif 'raw' in req:
        args += ['--data-raw', req['raw']]
    elif params:
        args += ['--data-raw', urllib.parse.urlencode(params),
                 '-H', 'Content-Type: application/x-www-form-urlencoded']
    return args, url, tmpfiles


def send(base, case, which='attack', payload=None):
    """-> (http code, seconds, body)"""
    args, url, tmp = request_args(base, case, which, payload)
    try:
        out = subprocess.run(args + ['-w', '\n__VP__%{http_code} %{time_total}', url],
                             capture_output=True, text=True, errors='replace').stdout
    finally:
        for t in tmp:
            os.remove(t)
    body, _, tail = out.rpartition('\n__VP__')
    code, t = (tail.split() + ['0', '0'])[:2]
    return int(code), float(t), body


def attack_succeeds(case, base):
    """Return (succeeded, detail) for the attack against base, by the case's success test."""
    s = case['success']
    if s['type'] == 'time':
        payload = s['payload'].replace('{SLEEP}', str(s['seconds']))
        _, slow, _ = send(base, case, 'attack', payload)
        _, fast, _ = send(base, case, 'attack', s.get('fast_payload', 'x'))
        return (slow - fast) > s['seconds'] * 0.75, f'{slow:.2f}s vs {fast:.2f}s'
    if s['type'] == 'status':
        code, _, _ = send(base, case, 'attack', s['payload'])
        return code == s['expect'], f'http {code}'
    if s['type'] == 'contains':
        # attacker-controlled marker appears in the response only when the code is exploitable
        _, _, body = send(base, case, 'attack', s['payload'])
        hit = s['marker'] in body
        return hit, 'marker ' + ('found' if hit else 'absent')
    if s['type'] == 'effect':
        # stored/state effect: optional wp-cli reset, the attack, then a wp-cli check whose output must contain
        # the marker (e.g. a created admin user, a changed option, a stored XSS string in the DB)
        if s.get('reset'):
            sh(T, 'wp', *wp_args(s['reset']), check=False)
        send(base, case, 'attack', s['payload'])
        out = sh(T, 'wp', *wp_args(s['check']), check=False)
        hit = s['marker'] in out
        return hit, 'effect ' + ('found' if hit else 'absent')
    raise ValueError('unknown success type ' + s['type'])


def wp_args(cmd):
    """wp-cli args from a case string or list: a list is taken as-is; 'eval <php>' keeps the PHP as one
    argument (quotes inside PHP must survive); anything else is split like a shell would."""
    if isinstance(cmd, list):
        return [str(x) for x in cmd]
    cmd = cmd.strip()
    if cmd.startswith('wp '):
        cmd = cmd[3:]
    if cmd.startswith('eval '):
        code = cmd[5:].strip()
        if len(code) > 1 and code[0] == code[-1] and code[0] in '\'"' and code.count(code[0]) == 2:
            code = code[1:-1]   # 'eval "<php>"' written shell-style
        return ['eval', code]
    return shlex.split(cmd)


def attack_payload(case):
    s = case['success']
    return s.get('payload', 'x').replace('{SLEEP}', str(s.get('seconds', 0)))


def shape_variants(case):
    """The same attack in the other request shapes PHP accepts. $_REQUEST (what WordPress admin-ajax and most
    plugins read) merges the query string and the body, so a rule that only looks at one of them is bypassable.
    Yields (name, case copy). JSON / raw / multipart bodies have no equivalent shape and are not varied.
    REST routes are also reachable as /?rest_route=<route>, and WordPress matches them case-insensitively."""
    a = case['attack']
    m = re.match(r'(?:/index\.php)?/wp-json(/[^?]+)(?:\?(.*))?$', a['path'])
    if m:
        def rest(path, query):
            c = json.loads(json.dumps(case))
            c['attack'].update(path=path, query={**query, **a.get('query', {})})
            return c
        inline = dict(urllib.parse.parse_qsl(m[2] or '', keep_blank_values=True))
        yield 'REST route in rest_route', rest('/', {**inline, 'rest_route': urllib.parse.unquote(m[1])})
        yield 'REST route in upper case', rest('/wp-json' + re.sub(r'%[0-9a-fA-F]{2}|[a-z]', lambda x: x[0].upper(), m[1]), inline)
    if any(k in a for k in ('json', 'raw', 'files')):
        return
    method = a.get('method', 'GET').upper()
    allp = {**a.get('query', {}), **a.get('params', {})}
    if not allp:
        return
    def variant(**kw):
        c = json.loads(json.dumps(case))
        c['attack'] = {k: v for k, v in a.items() if k not in ('query', 'params', 'method')}
        c['attack'].update(kw)
        return c
    if method != 'GET':
        yield 'params in query string, same method', variant(method=method, query=allp, params={})
        yield 'GET with params in query string', variant(method='GET', query=allp)
    else:
        yield 'POST with params in body', variant(method='POST', params=allp, query={})


# Requests every WordPress / WooCommerce site gets, in the same shape as "legit". No rule may block them, whatever its
# plugin is. They must not get a 403 from WordPress itself, or they would prove nothing (--normal prints the codes).
# Added after a rule for [word] in any argument stopped WooCommerce checkouts (stefanpejcic/OpenPanel#1538).
ADDRESS = {'first_name': 'Ana', 'last_name': "O'Neil", 'company': 'Smith & Sons (UK)', 'country': 'US', 'address_1': '12 Main St. #4',
           'address_2': '', 'city': 'San Francisco', 'state': 'CA', 'postcode': '94103', 'phone': '+1 (415) 555-0100',
           'email': 'ana@example.com'}
CHECKOUT = {**{'billing_' + k: x for k, x in ADDRESS.items()}, 'payment_method': 'cod', 'terms': 'on',
            'order_comments': "Please call before delivery (after 5pm); it's a gift",
            'cart[9bf31c7ff062936a96d3c8bd1f8f2ff3][qty]': '1', 'shipping_method[0]': 'flat_rate:1',
            '_wp_http_referer': '/checkout/?utm_campaign=[Search] Brand'}
POST_CONTENT = '<!-- wp:paragraph --><p>Our work: [gallery ids="1,2" columns="2"] and [contact-form-7 id="5" title="Contact"]</p><!-- /wp:paragraph -->'
NORMAL = {
    'checkout refresh': {'method': 'POST', 'path': '/', 'query': {'wc-ajax': 'update_order_review'},
                         'params': {'security': '{NONCE:update-order-review}', 'payment_method': 'cod', 'country': 'US', 'state': 'CA',
                                    'postcode': '94103', 'city': 'San Francisco', 'has_full_address': 'true',
                                    'post_data': urllib.parse.urlencode(CHECKOUT)}},
    # some checkouts send post_data with the brackets not encoded
    'checkout refresh, plain brackets': {'method': 'POST', 'path': '/', 'query': {'wc-ajax': 'update_order_review'},
                                         'params': {'security': '{NONCE:update-order-review}',
                                                    'post_data': 'billing_city=Paris&cart[9bf31c7f][qty]=1&shipping_method[0]=flat_rate:1'}},
    'place order': {'method': 'POST', 'path': '/', 'query': {'wc-ajax': 'checkout'},
                    'params': {**CHECKOUT, 'woocommerce-process-checkout-nonce': '{NONCE:woocommerce-process_checkout}'}},
    'add to cart': {'method': 'POST', 'path': '/', 'query': {'wc-ajax': 'add_to_cart'}, 'params': {'product_sku': 'VP-SIMPLE', 'quantity': '1'}},
    'update cart': {'method': 'POST', 'path': '/cart/',
                    'params': {'cart[9bf31c7ff062936a96d3c8bd1f8f2ff3][qty]': '2', 'coupon_code': '', 'update_cart': 'Update cart',
                               'woocommerce-cart-nonce': '{NONCE:woocommerce-cart}'}},
    'block cart': {'method': 'POST', 'path': '/wp-json/wc/store/v1/batch', 'query': {'_locale': 'site'},
                   'json': {'requests': [{'path': '/wc/store/v1/cart/update-customer', 'method': 'POST', 'cache': 'no-store',
                                          'headers': {'Nonce': '{NONCE:wc_store_api}'}, 'body': {'billing_address': ADDRESS}}]}},
    'shop filter': {'path': '/shop/', 'query': {'orderby': 'price', 'min_price': '5', 'max_price': '50', 'filter_color': 'red,blue'}},
    'save post, block editor': {'method': 'POST', 'path': '/wp-json/wp/v2/posts', 'query': {'_locale': 'user'}, 'auth': 'editor',
                                'headers': {'X-WP-Nonce': '{NONCE}'},
                                'json': {'title': 'Our work [2026]', 'status': 'draft', 'content': POST_CONTENT}},
    'save post, classic editor': {'method': 'POST', 'path': '/wp-admin/post.php', 'auth': 'editor',
                                  'params': {'action': 'editpost', 'post_ID': '1', 'post_type': 'post', '_wpnonce': '{NONCE:update-post_1}',
                                             'post_title': 'Hello world!', 'content': POST_CONTENT, 'post_status': 'publish', 'comment_status': 'open', 'save': 'Update'}},
    'editor heartbeat': {'method': 'POST', 'path': '/wp-admin/admin-ajax.php', 'auth': 'editor',
                         'params': {'action': 'heartbeat', '_nonce': '{NONCE:heartbeat-nonce}', 'interval': '60', 'screen_id': 'post',
                                    'has_focus': 'true', 'data[wp-refresh-post-lock][post_id]': '1'}},
    'comment': {'method': 'POST', 'path': '/wp-comments-post.php',
                'params': {'comment_post_ID': '1', 'comment_parent': '0', 'author': "Ana O'Neil", 'email': 'ana@example.com',
                           'url': 'https://example.com/', 'comment': "Thanks, it's great! Does it work with 2 & 3?", 'submit': 'Post Comment'}},
    'login': {'method': 'POST', 'path': '/wp-login.php',
              'params': {'log': 'ana@example.com', 'pwd': 'not-the-password', 'rememberme': 'forever', 'wp-submit': 'Log In',
                         'redirect_to': 'http://wp.test/wp-admin/edit.php?post_type=page&paged=2', 'testcookie': '1'}},
    'contact form': {'method': 'POST', 'path': '/',
                     'params': {'your-name': "Ana O'Neil", 'your-email': 'ana@example.com', 'your-subject': 'Price for 10+ items?',
                                'your-message': 'Hi,\nis https://example.com/shop/?color=red&size=42 in stock?\nThanks (Ana)'}},
    'ad click': {'path': '/', 'query': {'utm_source': 'google', 'utm_medium': 'cpc', 'utm_campaign': '[Search] Brand - US',
                                        'utm_term': 'running shoes', 'gclid': 'EAIaIQobChMI-example_BwE'}},
    'search': {'path': '/', 'query': {'s': "men's shoes (size 42)"}},
}


def send_normal():
    """-> {name: http code} for all NORMAL requests through the WAF. Logins and nonces come from wp-cli, one call per role."""
    actions = {}
    for req in NORMAL.values():
        role = actions.setdefault(req.get('auth', 'anon'), set())
        walk(req, lambda s: role.update(m.group(1) or 'wp_rest' for m in NONCE_RE.finditer(s)) or s)
    sessions = {role: session(role, a) for role, a in actions.items()}

    def one(req):
        s = sessions[req.get('auth', 'anon')]
        req = walk(req, lambda x: NONCE_RE.sub(lambda m: s['nonces'][m.group(1) or 'wp_rest'], x))
        req.pop('auth', None)
        if s['cookie']:
            req['headers'] = {**req.get('headers', {}), 'Cookie': s['cookie']}
        return send(WAF, {'normal': req}, 'normal')[0]
    with ThreadPoolExecutor(4) as pool:
        return dict(zip(NORMAL, pool.map(one, NORMAL.values())))


# CRS alone refuses some of them (saving a post with shortcodes), which would hide what the tested rule does: in this check
# its anomaly threshold is out of reach, so only the tested rules can block
NO_CRS = "SecAction \"id:41099999,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=100000\"\n"


def normal_blocked(rules):
    """-> (names of the NORMAL requests the rules in this file block, {name: http code}, ids of the blocking rules).
    A request WordPress refuses without the rules too is not the rule's fault. Leaves no rules loaded."""
    tmp = os.path.join(HOME, 'vp', 'work', f'normal-{os.getpid()}.conf')

    def codes_with(text):
        open(tmp, 'w').write(NO_CRS + text)
        tool('rules', tmp)
        return send_normal()
    try:
        start = os.path.getsize(AUDIT) if os.path.exists(AUDIT) else 0
        codes = codes_with(open(rules).read())
        dead = [n for n, c in codes.items() if c == 0]
        if dead:
            raise RuntimeError('no answer to normal requests: ' + ', '.join(dead))
        refused = [n for n, c in codes.items() if c == 403]
        ids = []
        if refused:
            with open(AUDIT) as f:
                f.seek(start)
                ids = sorted(set(re.findall(r'id \\?"(41\d{6})\\?"', f.read())))
            without = codes_with('')
            refused = [n for n in refused if without[n] != 403]
        return refused, codes, ids
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
        set_rules(None)


def crs_rule_ids():
    """CRS rule ids from the last audit log transaction (excluding our 410xxxxx)."""
    if not os.path.exists(AUDIT):
        return []
    last = [l for l in open(AUDIT).read().splitlines() if l.strip()][-1:]
    if not last:
        return []
    ids = re.findall(r'id \\?"(\d+)\\?"', last[0])
    return sorted({i for i in ids if not i.startswith('41') and not i.startswith('949') and not i.startswith('980')})


def set_rules(path):
    tool('rules', path) if path else open(os.path.join(HOME, 'vp', 'testenv', 'rules', 'candidate.conf'), 'w').write('# none\n')
    if not path:
        tool('reload')


def run(case_path):
    case = json.load(open(case_path))
    slug, vuln, fixed = case['slug'], case['vulnerable'], case['fixed']
    cand = case_path.replace('.json', '.conf')
    v = {'cve': case['cve'], 'type': case['type'], 'slug': slug, 'class': case['class'],
         'tested': time.strftime('%Y-%m-%d', time.gmtime())}

    # 1-2. clean site, vulnerable install + exploit proof, no WAF
    # (from the snapshot, so the case cannot depend on state left over from manual testing)
    tool('fresh')
    tool('plugin', slug, vuln)
    for cmd in case.get('setup', []):
        wp(*wp_args(cmd))
    if case.get('setup'):
        tool('warm')   # setup may have activated more plugins
    set_rules(None)
    ok, detail = attack_succeeds(case, DIRECT)
    v['reproduce'] = detail
    if not ok:
        v['verdict'] = 'cannot-reproduce'
        return v

    # 3. CRS gate (no candidate rule)
    code, _, _ = send(WAF, case, 'attack', attack_payload(case))
    if code == 403:
        v['verdict'] = 'crs-covered'
        v['crs_rules'] = crs_rule_ids()
        return v

    # 4. candidate rule
    if not os.path.exists(cand):
        v['verdict'] = 'needs-rule'
        return v
    set_rules(cand)
    acode, _, _ = send(WAF, case, 'attack', attack_payload(case))
    lcode, _, _ = send(WAF, case, 'legit')
    v['attack_blocked'] = acode == 403
    v['legit_ok'] = 200 <= lcode < 400   # 201 for REST creates, 302 after a form save
    if not (v['attack_blocked'] and v['legit_ok']):
        v['verdict'] = 'rule-failed'
        return v

    # 4b. every other request shape that exploits without the WAF must be blocked by the rule too
    v['shapes'] = {}
    for name, var in shape_variants(case):
        works, _ = attack_succeeds(var, DIRECT)
        if not works:
            v['shapes'][name] = 'not exploitable'
            continue
        code, _, _ = send(WAF, var, 'attack', attack_payload(var))
        v['shapes'][name] = 'blocked' if code == 403 else f'BYPASS (http {code})'
    if any(s.startswith('BYPASS') for s in v['shapes'].values()):
        v['verdict'] = 'rule-failed'
        v['reason'] = 'rule bypassed: ' + ', '.join(k for k, s in v['shapes'].items() if s.startswith('BYPASS'))
        return v

    # 4c. everyday requests that have nothing to do with the plugin
    blocked, _, _ = normal_blocked(cand)
    v['normal_requests'] = {n: 'BLOCKED' if n in blocked else 'passed' for n in NORMAL}
    if blocked:
        v['verdict'] = 'rule-failed'
        v['reason'] = ('rule is too broad, it blocks normal requests of any site: ' + ', '.join(blocked)
                       + '. Limit it to the path or parameters of the plugin. First one: ' + json.dumps(NORMAL[blocked[0]])[:600])
        return v

    # 5. fixed version no longer exploitable
    wp('plugin', 'install', slug, f'--version={fixed}', '--force')
    set_rules(None)
    still, fdetail = attack_succeeds(case, DIRECT)
    v['fixed_safe'] = not still
    v['fixed_detail'] = fdetail
    v['verdict'] = 'rule-verified' if not still else 'fix-mismatch'
    return v


def env_info():
    crs = sh('git', '-C', os.path.join(HOME, 'vp', 'coreruleset'), 'log', '-1', '--format=%h %cs', check=False)
    img = sh('podman', 'image', 'inspect', 'docker.io/openpanel/caddy-coraza:latest',
             '--format', '{{.Id}}', check=False)[:19]
    op = None
    try:
        import urllib.request
        op = json.load(urllib.request.urlopen('https://api.openpanel.com/v2/statistics/', timeout=10)).get('latest_version')
    except Exception:
        pass
    return {'crs': crs, 'coraza_image': img, 'openpanel': op,
            'tested_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}


def evidence(case, v):
    """Reproducible record committed next to the rule: what was done and how it was confirmed."""
    return {
        'cve': v['cve'], 'slug': v['slug'], 'type': v['type'], 'class': v['class'],
        'vulnerable': case['vulnerable'], 'fixed': case['fixed'],
        'verdict': v['verdict'],
        'env': env_info(),
        'reproduce': v.get('reproduce'),
        'crs_gate': {'covered': v['verdict'] == 'crs-covered', 'crs_rules': v.get('crs_rules', [])},
        'rule': {'attack_blocked': v.get('attack_blocked'), 'legit_ok': v.get('legit_ok'),
                 'other_request_shapes': v.get('shapes'), 'fixed_safe': v.get('fixed_safe'),
                 'normal_requests': v.get('normal_requests')},
        'request': {'method': case['attack'].get('method', 'GET').upper(), 'path': case['attack']['path'],
                    'auth': case['attack'].get('auth', case.get('auth')) or 'anonymous',
                    'param': sorted(set(case['attack'].get('params', {})) | set(case['attack'].get('query', {}))
                                    | set(case['attack'].get('json', {}) if isinstance(case['attack'].get('json'), dict) else [])
                                    | set(case['attack'].get('files', {}))),
                    'sink': sorted(k for part in ('params', 'query', 'json', 'files')
                                   for k, val in (case['attack'].get(part) or {}).items()
                                   if isinstance(case['attack'].get(part), dict) and '{PAYLOAD}' in json.dumps(val)),
                    'success': case['success']},
        # appended to when a false-positive report leads to a change
        'history': [{'date': v['tested'], 'note': 'initial automated verification', 'verdict': v['verdict']}],
    }


if __name__ == '__main__':
    if sys.argv[1:2] == ['--normal']:
        tool('fresh')
        blocked, codes, ids = normal_blocked(sys.argv[2])
        for n, c in codes.items():
            print(c, 'BLOCKED' if n in blocked else 'refused without the rules too' if c == 403 else 'passed', n)
        print('blocking rules:', ' '.join(ids) or 'none')
        sys.exit(1 if blocked else 0)
    outdir = os.path.join(HOME, 'vp', 'out')
    os.makedirs(os.path.join(outdir, 'evidence'), exist_ok=True)
    out = []
    for p in sys.argv[1:]:
        case = json.load(open(p))
        try:
            v = run(p)
        except Exception as e:
            v = {'cve': case['cve'], 'type': case['type'], 'slug': case['slug'], 'class': case['class'],
                 'tested': time.strftime('%Y-%m-%d', time.gmtime()), 'verdict': 'runner-error',
                 'reason': str(e).splitlines()[0][:300]}
        ev = evidence(case, v)
        json.dump(ev, open(os.path.join(outdir, 'evidence', v['cve'] + '.json'), 'w'), indent=2)
        out.append(v)
    vpath = os.path.join(outdir, 'verdicts.json')
    allv = {x['cve']: x for x in json.load(open(vpath))} if os.path.exists(vpath) else {}
    for x in out:
        allv[x['cve']] = {**allv.get(x['cve'], {}), **x}
    json.dump(list(allv.values()), open(vpath, 'w'), indent=2)
    print(json.dumps(out, indent=2))
