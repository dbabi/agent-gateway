"""Check the synced wiki: every link is absolute (https, mailto or #) or names a page of the wiki; count the links
to the design docs and the threat model. Usage: python3 -I outcheck.py <wiki clone>"""
import os, re, sys
LINK = re.compile(r'(!?)\[([^\]]*)\]\(([^)\s]+)\)')
ATTR = re.compile(r'\b(src|href)="([^"]+)"')
REF = re.compile(r'^\[[^\]]+\]:\s*(\S+)', re.M)
d = sys.argv[1]
pages = {f[:-3] for f in os.listdir(d) if f.endswith('.md')}
bad, design = 0, {}
for f in sorted(os.listdir(d)):
    if not f.endswith('.md'):
        continue
    t = open(os.path.join(d, f), encoding='utf-8').read()
    t = re.sub(r'(?ms)^\s*```.*?^\s*```', '', t)
    for target in [m[2] for m in LINK.findall(t)] + [m[1] for m in ATTR.findall(t)] + REF.findall(t):
        if re.match(r'(https?:|mailto:|#)', target):
            for k in ('docs/design/ARCHITECTURE.md', 'docs/design/PLAN.md', 'docs/THREAT-MODEL.md'):
                if '/blob/main/' + k in target:
                    design.setdefault(k, set()).add(f)
            continue
        if target.split('#')[0] not in pages:
            print('%s: relative link left: %s' % (f, target)); bad += 1
for k in sorted(design):
    print('%s is linked from %d pages: %s' % (k, len(design[k]), ', '.join(sorted(design[k]))))
print('%d relative links left' % bad)
sys.exit(1 if bad else 0)
