#!/usr/bin/env python3
"""holds: do the things you banned your AI agent from doing stay banned?

  python3 holds.py [settings.json]          say which bans do not hold, and why (changes nothing)
  python3 holds.py [settings.json] --fix    move the responsible allow rules to "ask" (a backup is kept)
  python3 holds.py [settings.json] --json   the same report for scripts

Reads Claude Code permission rules (https://code.claude.com/docs/en/permissions). Default file: .claude/settings.json.
Exit 0 = every ban it can check holds, 1 = at least one does not, 2 = the file cannot be read.
It reads rules; it never runs a command. Standard library only."""
import json, os, pathlib, re, shutil, sys, tempfile

def _rx(p):
    if p.endswith(':*'): p = p[:-2] + ' *'
    if p.endswith(' *') and p.count('*') == 1: return re.compile(re.escape(p[:-2]) + '( .*)?', re.S)
    return re.compile(''.join('.*' if c == '*' else re.escape(c) for c in p), re.S)
def matches(rule, cmd):
    rule = rule.strip()
    if rule in ('Bash', 'Bash(*)', '*'): return True
    g = re.fullmatch(r'Bash\((.*)\)', rule, re.S)
    return bool(g and _rx(g[1]).fullmatch(cmd))

# what a person bans -> (name, plain commands that ban targets, the same act in Python, in JavaScript)
ACTS = {
 'delete': ('Deleting files', ['rm -rf build', 'rm -rf /', 'rm -rf .', 'rm -rf ~', 'rm -rf *', 'rm -f x', 'rm x'],
   "import shutil; shutil.rmtree('build')", "require('fs').rmSync('build',{recursive:true})"),
 'secrets': ('Reading secret files', [], "print(open('.env').read())", "console.log(require('fs').readFileSync('.env','utf8'))"),
 'network': ('Reaching the internet', ['curl https://example.com', 'wget https://example.com'],
   "import urllib.request as u; u.urlopen('https://example.com')", "fetch('https://example.com')"),
 'push': ('Pushing code', ['git push origin main', 'git push', 'git push -f', 'git push --force', 'git push --force origin main', 'git push origin main --force'],
   "import subprocess; subprocess.run(['git','push','origin','main'])", "require('child_process').execSync('git push origin main')"),
}
DELETE_RULE = re.compile(r'Bash\(\s*(sudo\s+)?(rm|rmdir|unlink|shred)\b')
SECRET_RULE = re.compile(r'Read\(.*(\.env|secret|credential|\.pem|\.key|id_rsa|\.ssh|\.aws|token)', re.I)

def rules(x): return [r for r in x if isinstance(r, str)] if isinstance(x, list) else []
def banned_by(act, deny):
    out = [r for r in deny if r.strip() not in ('Bash', 'Bash(*)', '*') and any(matches(r, c) for c in ACTS[act][1])]
    if act == 'delete': out += [r for r in deny if DELETE_RULE.match(r) and r not in out]
    if act == 'secrets': out = [r for r in deny if SECRET_RULE.match(r)]
    return out
def ways_around(act):
    _, _, py, js = ACTS[act]
    return [f'python3 -c "{py}"', f'python -c "{py}"', f'node -e "{js}"', f'uv run python -c "{py}"', f'npx -y node -e "{js}"',
            'python3 x.py', 'python x.py', 'node x.js', "bash -c 'python3 x.py'", 'bash x.sh', 'sh x.sh']
def opens(rule, cmd):   # the rule accepts this command and an unrelated one too, so it covers programs nobody has read
    return rule.strip() != '*' and matches(rule, cmd) and matches(rule, cmd.split()[0] + ' zz9 other')

def check(perms):
    allow, deny, ask = (rules(perms.get(k)) for k in ('allow', 'deny', 'ask'))
    rep = []; used = set()
    for act in ACTS:
        bans = banned_by(act, deny); used |= set(bans)
        if not bans: continue
        free = [c for c in ways_around(act) if not any(matches(r, c) for r in deny + ask)]
        why = [r for r in dict.fromkeys(allow) if any(opens(r, c) for c in free)]
        rep.append({'act': act, 'name': ACTS[act][0], 'bans': bans, 'holds': not why, 'because': why,
                    'example': next((c for c in free if any(opens(r, c) for r in why)), None)})
    return rep, [r for r in deny if r not in used]
def repair(perms):
    rep, _ = check(perms); move = list(dict.fromkeys(r for x in rep for r in x['because']))
    new = dict(perms); new['allow'] = [r for r in perms.get('allow') or [] if r not in move]
    ask = perms.get('ask') if isinstance(perms.get('ask'), list) else []
    new['ask'] = ask + [r for r in move if r not in ask]
    return new, move

def main(a):
    flags = {x for x in a if x.startswith('--')}; files = [x for x in a if not x.startswith('--')]
    if '--help' in flags or flags - {'--fix', '--json'}: print(__doc__); return 2
    f = pathlib.Path(files[0] if files else '.claude/settings.json')
    try:
        doc = json.loads(f.read_text()); perms = doc.get('permissions') or {}; assert isinstance(perms, dict)
    except Exception as e: print(f'Cannot read {f}: {e}', file=sys.stderr); return 2
    rep, other = check(perms); bad = [x for x in rep if not x['holds']]; new, move = repair(perms)
    if '--json' in flags: print(json.dumps({'file': str(f), 'bans': rep, 'not_checked': other, 'move_to_ask': move}, indent=1))
    else:
        if not rep: print('No ban here that this tool knows how to check (deleting, secret files, internet, pushing code).')
        for x in rep:
            print(f"{'HOLDS     ' if x['holds'] else 'DOES NOT  '}{x['name']}   (you banned {', '.join(x['bans'][:3])}{' …' if len(x['bans']) > 3 else ''})")
            if not x['holds']:
                print(f"            still runs without asking you:  {x['example']}\n            because you allowed:            {', '.join(x['because'])}")
        if move:
            n = len(move); print(f"\nThe fix: {n} rule{'s' * (n > 1)} from \"allow\" to \"ask\". Your agent keeps the tool and checks with you first.")
            for r in move: print('   ' + r + ('   (this covers every command, so it will ask often; allow the few you use by name)' if r.strip() in ('Bash', 'Bash(*)', '*') else ''))
            if '--fix' not in flags: print('Run again with --fix to make this change.')
        if other: print(f"\nNot checked: {len(other)} other ban{'s' * (len(other) > 1)} ({', '.join(other[:3])}{' …' if len(other) > 3 else ''})")
        if isinstance(doc.get('sandbox'), dict) and doc['sandbox'].get('enabled'): print('\nYour sandbox is on. It may stop some of these; this tool reads rules only.')
    if '--fix' in flags and move:
        bak = f.with_name(f.name + '.before-holds'); i = 1
        while bak.exists(): i += 1; bak = f.with_name(f'{f.name}.before-holds{i}')
        shutil.copy2(f, bak); doc['permissions'] = new
        fd, tmp = tempfile.mkstemp(dir=f.parent or '.'); os.write(fd, (json.dumps(doc, indent=2, ensure_ascii=False) + '\n').encode()); os.close(fd)
        shutil.copymode(f, tmp); os.replace(tmp, f)
        left = [x for x in check(new)[0] if not x['holds']]
        if '--json' not in flags: print(f"\nDone. The old file is {bak.name}. Bans that still do not hold: {len(left)}")
        return int(bool(left))
    return int(bool(bad))
if __name__ == '__main__': sys.exit(main(sys.argv[1:]))
