import json, pathlib, subprocess, sys, tempfile, unittest
H = pathlib.Path(__file__).with_name('holds.py')
def run(perms, *a, keep=None):
    d = keep or tempfile.mkdtemp(); f = pathlib.Path(d) / 'settings.json'
    if perms is not None: f.write_text(perms if isinstance(perms, str) else json.dumps({'model': 'x', 'permissions': perms}))
    p = subprocess.run([sys.executable, '-I', str(H), str(f), *a], capture_output=True, text=True); return p, f
class T(unittest.TestCase):
    def test_open(self):
        p, _ = run({'allow': ['Bash(python3 *)', 'Bash(ls *)'], 'deny': ['Bash(rm *)']}); self.assertEqual(p.returncode, 1); self.assertIn('Bash(python3 *)', p.stdout); self.assertNotIn('Bash(ls *)', p.stdout)
    def test_holds(self):
        p, _ = run({'allow': ['Bash(ls *)', 'Bash(git log *)'], 'deny': ['Bash(rm *)']}); self.assertEqual(p.returncode, 0); self.assertIn('HOLDS', p.stdout)
    def test_one_script_is_not_a_door(self): self.assertEqual(run({'allow': ['Bash(python3 x.py)'], 'deny': ['Bash(rm *)']})[0].returncode, 0)
    def test_ask_or_deny_closes(self):
        for k in ('ask', 'deny'): 
            q = {'allow': ['Bash(python3 *)'], 'deny': ['Bash(rm *)']}; q[k] = q.get(k, []) + ['Bash(python3 *)']; self.assertEqual(run(q)[0].returncode, 0)
    def test_bare_star_allow_is_skipped_by_the_agent(self): self.assertEqual(run({'allow': ['*'], 'deny': ['Bash(rm *)']})[0].returncode, 0)
    def test_secret(self): self.assertEqual(run({'allow': ['Bash(node:*)'], 'deny': ['Read(./.env)']})[0].returncode, 1)
    def test_unknown_ban_is_said(self): self.assertIn('Not checked: 1', run({'allow': ['Bash'], 'deny': ['Bash(sudo *)']})[0].stdout)
    def test_fix(self):
        p, f = run({'allow': ['Bash(python3 *)', 'Bash(ls *)'], 'deny': ['Bash(rm *)']}, '--fix'); j = json.loads(f.read_text())
        self.assertEqual(p.returncode, 0); self.assertEqual(j['model'], 'x'); self.assertEqual(j['permissions'], {'allow': ['Bash(ls *)'], 'deny': ['Bash(rm *)'], 'ask': ['Bash(python3 *)']})
        self.assertIn('Bash(python3 *)', json.loads(f.with_name('settings.json.before-holds').read_text())['permissions']['allow'])
        self.assertEqual(run(None, keep=f.parent)[0].returncode, 0)
    def test_report_changes_nothing(self):
        p, f = run({'allow': ['Bash'], 'deny': ['Bash(rm *)']}); self.assertEqual(json.loads(f.read_text())['permissions']['allow'], ['Bash']); self.assertEqual(len(list(f.parent.iterdir())), 1)
    def test_bad_file(self): self.assertEqual(run('{oops')[0].returncode, 2)
    def test_odd_types(self): self.assertEqual(run({'allow': None, 'deny': ['Bash(rm *)', 3], 'ask': 'x'})[0].returncode, 0)
if __name__ == '__main__': unittest.main()
