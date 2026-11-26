exec(open('kp.py').read().split('cands = list')[0].replace("c, bl = slot(slots[41])", "c, bl = slot(slots[1])"))
import itertools
C = base64.b64decode(b'lWJMOnvRTkf2FZmqLRIm0f038A==')
print("C", len(C), C.hex())
X = dict(('t%x' % a, t) for a, t in tabs.items())
X['K0'] = K0; X['T1220'] = T1
X['KS'] = bytes.fromhex('af375414ff6a92150965975d66ec6de207b92d64')
X['KB'] = bytes.fromhex('29aa540361b46b6681b67842208259139a94e950')
X['K1'] = bytes.fromhex('3da3d1512367624f5d66a021806c7a0e8c107e79')
ok = re.compile(rb'^[a-z0-9\-\.]{4,}\.[a-z]{2,10}(/[a-z0-9]*)*/?$')
hits = []
for a, ka in X.items():
    o = custom(ka, C)
    if ok.match(o): hits.append(('one', a, o))
    for b, kb in X.items():
        if a == b: continue
        o2 = custom(kb, o)
        if ok.match(o2): hits.append(('seq', a + '>' + b, o2))
        o3 = custom(bytes(x ^ y for x, y in zip(ka, kb)), C)
        if ok.match(o3): hits.append(('xor', a + '^' + b, o3))
print(f"keys {len(X)}, hits {len(hits)}")
for h in hits[:20]: print(h)
