"""Check every relative markdown link in docs/wiki/*.md: the file exists, and an anchor names a heading in it.
Usage: python3 -I linkcheck.py <repo root>"""
import os, re, sys

LINK = re.compile(r'(!?)\[([^\]]*)\]\(([^)\s]+)\)')
ATTR = re.compile(r'\b(src|href)="([^"]+)"')
FENCE = re.compile(r'^\s*```')

def slugs(path):
    out, seen, fenced = set(), {}, False
    for line in open(path, encoding='utf-8'):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        m = re.match(r'^(#{1,6})\s+(.*?)\s*#*\s*$', line)
        if not m:
            continue
        text = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', m.group(2))  # link text only
        s = text.strip().lower()
        s = re.sub(r'[^\w\- ]', '', s)  # GitHub drops punctuation but - and _
        s = s.replace(' ', '-')
        n = seen.get(s, 0)
        seen[s] = n + 1
        out.add(s if n == 0 else '%s-%d' % (s, n))
    return out

def main(root):
    wiki = os.path.join(root, 'docs', 'wiki')
    bad = 0
    for name in sorted(os.listdir(wiki)):
        if not name.endswith('.md'):
            continue
        src = os.path.join(wiki, name)
        text = open(src, encoding='utf-8').read()
        # drop fenced code blocks
        text = re.sub(r'(?ms)^\s*```.*?^\s*```', '', text)
        targets = [m[2] for m in LINK.findall(text)] + [m[1] for m in ATTR.findall(text)]
        for t in targets:
            if re.match(r'(https?:|mailto:)', t):
                continue
            path, _, anchor = t.partition('#')
            full = os.path.normpath(os.path.join(wiki, path)) if path else src
            if not os.path.exists(full):
                print('%s: missing %s' % (name, t)); bad += 1; continue
            if anchor and full.endswith('.md') and anchor not in slugs(full):
                print('%s: no anchor %s' % (name, t)); bad += 1
    print('%d bad links' % bad)
    return 1 if bad else 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
