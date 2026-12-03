#!/usr/bin/env python3
"""Tests of the SP1 fork build check (sp1-fork-check.sh; hemilabs/sp1 docs/metal-port/C1.md).

    test-sp1-fork-check.py [--repo DIR]

What a release build does must not change, and a fork build check must build the commit it names:
1. Dockerfile.build: each of the three sp1-gpu-server stages declares SP1_SERVER_GIT/SP1_SERVER_REV,
   mounts the sp1-fork stage, and has no GitHub URL of its own left. Then each stage's commit and
   repository logic is run in sh with a stub `cargo`: with nothing set it installs Cargo.lock's commit
   from GitHub as before; with both set it installs those; a commit that is not 40 hex digits, or a
   Cargo.lock without the fork, stops the build before cargo runs.
2. build-windows.yml's Build step, the same logic in bash, the same cases.
3. The workflows' expressions per event, with test-workflow-expressions.py's evaluator: push,
   pull_request, release.yml's workflow_call and a plain dispatch run every job as before, with
   empty SP1_SERVER_* (so no --build-arg is added); a dispatch with sp1_server_only runs only
   sp1-server-windows.
4. sp1-fork-check.sh: usage errors exit 2; the dry-run commands; --prepare-only on a shallow clone
   makes a self-contained one-commit repository with the same tree, the same name on a rerun.
Exit 0 when every case passes.
"""
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
if len(sys.argv) >= 3 and sys.argv[1] == '--repo':
    REPO = os.path.abspath(sys.argv[2])

spec = importlib.util.spec_from_file_location('wfx', os.path.join(HERE, 'test-workflow-expressions.py'))
wfx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wfx)

passed = failed = 0


def check(name, got, want):
    global passed, failed
    if got == want:
        passed += 1
    else:
        failed += 1
        print(f'FAIL {name}: got {got!r}, want {want!r}')


LOCK_REV = '1' * 40
FORK_REV = 'abcdef0123456789abcdef0123456789abcdef01'
LOCK = f'''[[package]]
name = "sp1-sdk"
version = "6.8.1"
source = "git+https://github.com/hemilabs/sp1?rev={LOCK_REV}#{LOCK_REV}"
'''
GITHUB = 'https://github.com/hemilabs/sp1'
LOCAL = 'file:///sp1-fork/sp1.git'
# (label, SP1_SERVER_REV, SP1_SERVER_GIT, lock) -> exit ok, cargo's --git, cargo's --rev
CASES = [
    ('release build (nothing set)', None, None, LOCK, True, GITHUB, LOCK_REV),
    ('release build (both empty)', '', '', LOCK, True, GITHUB, LOCK_REV),
    ('local fork check', FORK_REV, LOCAL, LOCK, True, LOCAL, FORK_REV),
    ('dispatched check, GitHub', FORK_REV, '', LOCK, True, GITHUB, FORK_REV),
    ('short commit', 'abcdef0', LOCAL, LOCK, False, None, None),
    ('branch name', 'zkminer/metal', LOCAL, LOCK, False, None, None),
    ('no fork in Cargo.lock', None, None, '[[package]]\nname = "x"\n', False, None, None),
]


def run_logic(label, script, shell, rev, git, lock, ok, want_git, want_rev, lockpath_token, extra_env=None):
    with tempfile.TemporaryDirectory() as tmp:
        bindir = os.path.join(tmp, 'bin')
        os.mkdir(bindir)
        log = os.path.join(tmp, 'cargo.args')
        with open(os.path.join(bindir, 'cargo'), 'w') as f:
            f.write(f'#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done > {log}\n')
        os.chmod(os.path.join(bindir, 'cargo'), 0o755)
        lockfile = os.path.join(tmp, 'Cargo.lock')
        with open(lockfile, 'w') as f:
            f.write(lock)
        body = script.replace(lockpath_token, lockfile)
        env = {'PATH': bindir + os.pathsep + os.environ['PATH'], **(extra_env or {})}
        if rev is not None:
            env['SP1_SERVER_REV'] = rev
        if git is not None:
            env['SP1_SERVER_GIT'] = git
        p = subprocess.run([shell, '-c', body], env=env, capture_output=True, text=True, cwd=tmp)
        check(f'{label}: exit ok', p.returncode == 0, ok)
        if (p.returncode == 0) != ok:
            print(f'  {label}: stderr: {p.stderr.strip()[-400:]}')
        if not ok:
            check(f'{label}: cargo not run', os.path.exists(log), False)
            return
        args = open(log).read().split('\n') if os.path.exists(log) else []
        got_git = args[args.index('--git') + 1] if '--git' in args else None
        got_rev = args[args.index('--rev') + 1] if '--rev' in args else None
        check(f'{label}: --git', got_git, want_git)
        check(f'{label}: --rev', got_rev, want_rev)
        check(f'{label}: --locked', '--locked' in args, True)
        check(f'{label}: installs sp1-gpu-server', 'sp1-gpu-server' in args, True)


# --------------------------------------------------------------------------- 1. Dockerfile.build
docker = open(os.path.join(REPO, 'Dockerfile.build')).read()
stages = {}
for m in re.finditer(r'^FROM \S+ AS (\S+)\n(.*?)(?=^FROM |\Z)', docker, re.S | re.M):
    stages[m.group(1)] = m.group(2)
check('sp1-fork stage exists', 'sp1-fork' in stages, True)


def code(body):
    """A stage's instructions: its lines that are not comments or blank."""
    return [ln for ln in body.splitlines() if ln.strip() and not ln.lstrip().startswith('#')]


check('sp1-fork stage holds only the placeholder', code(stages.get('sp1-fork', '')),
      ['COPY scripts/ci/sp1-fork/PLACEHOLDER /PLACEHOLDER'])
check('placeholder file exists', os.path.isfile(os.path.join(REPO, 'scripts/ci/sp1-fork/PLACEHOLDER')), True)
check('global SP1_SERVER_GIT ARG', 'ARG SP1_SERVER_GIT=\n' in docker.split('\nFROM ', 1)[0], True)
check('global SP1_SERVER_REV ARG', 'ARG SP1_SERVER_REV=\n' in docker.split('\nFROM ', 1)[0], True)
check('no stage installs from a fixed GitHub URL',
      re.findall(r'--git https://github.com/hemilabs/sp1\b', docker), [])
server_stages = ['build-sp1-server', 'build-sp1-server-hip', 'build-sp1-server-sycl']
check('every stage that installs sp1-gpu-server is one of the three',
      sorted(n for n, b in stages.items() if any('cargo install' in ln and 'sp1-gpu-server' in ln for ln in code(b))),
      sorted(server_stages))
for name in server_stages:
    body = stages.get(name, '')
    check(f'{name}: declares SP1_SERVER_GIT', '\nARG SP1_SERVER_GIT\n' in '\n' + body, True)
    check(f'{name}: declares SP1_SERVER_REV', '\nARG SP1_SERVER_REV\n' in '\n' + body, True)
    check(f'{name}: mounts sp1-fork', body.count('--mount=type=bind,from=sp1-fork,target=/sp1-fork \\'), 1)
    m = re.search(r'^    (REV=.*?cargo install [^\n]*sp1-gpu-server) \\$', body, re.S | re.M)
    check(f'{name}: has the commit logic', m is not None, True)
    if m:
        for case in CASES:
            run_logic(f'{name}: {case[0]}', m.group(1), '/bin/sh', *case[1:], '/build/Cargo.lock')

# --------------------------------------------------------------------------- 2. build-windows.yml
winwf = wfx.load_yaml(os.path.join(REPO, '.github/workflows/build-windows.yml'))
build = next(s for s in winwf['jobs']['sp1-server-windows']['steps'] if s.get('name') == 'Build')
script = build['run']
m = re.search(r'^(rev=.*?)^echo "::notice', script, re.S | re.M)
check('build-windows.yml: has the commit logic', m is not None, True)
if m:
    logic = m.group(1)
    check('build-windows.yml: both installs use $git', script.count('--git "$git" --rev "$rev"'), 2)
    for case in CASES:
        run_logic(f'build-windows.yml: {case[0]}', 'set -euo pipefail\n' + logic, 'bash', *case[1:], 'Cargo.lock',
                  {'SP1_GPU_BACKEND': 'cuda'})

# --------------------------------------------------------------------------- 3. expressions
rel = wfx.load_yaml(os.path.join(REPO, '.github/workflows/release.yml'))
calls = {j.get('uses'): (j.get('with') or {}) for j in rel['jobs'].values() if j.get('uses')}
all_windows = sorted(winwf['jobs'])
win_cases = [
    ('push', 'push', None),
    ('workflow_dispatch defaults', 'workflow_dispatch', {}),
    ('workflow_call with nothing', 'workflow_call', {}),
]
if './.github/workflows/build-windows.yml' in calls:
    win_cases.append(("workflow_call from release.yml's with:", 'workflow_call',
                      dict(calls['./.github/workflows/build-windows.yml'])))


def windows_jobs(ctx):
    """The jobs that run: a job whose `if` passes, all of whose needs ran (and succeeded, as
    `needs.x.result == 'success'` is evaluated with each need's result)."""
    ran = {}
    order = list(winwf['jobs'])
    for _ in order:
        for j in order:
            if j in ran:
                continue
            spec = winwf['jobs'][j]
            needs = spec.get('needs') or []
            needs = [needs] if isinstance(needs, str) else needs
            if any(n not in ran for n in needs):
                continue
            c = dict(ctx)
            c['needs'] = {n: {'result': 'success' if ran[n] else 'skipped'} for n in needs}
            cond = spec.get('if')
            if cond is None:
                ok = all(ran[n] for n in needs)
            else:
                expr = str(cond).strip()
                mm = wfx.EMBED.fullmatch(expr)
                expr = mm.group(1) if mm else expr
                if re.search(r'\b(success|failure|cancelled|always)\s*\(', expr):
                    ok = wfx.truthy(wfx.evaluate(expr, c, 'success' if all(ran[n] for n in needs) else 'skipped'))
                else:
                    ok = all(ran[n] for n in needs) and wfx.truthy(wfx.evaluate(expr, c))
            ran[j] = ok
    return sorted(j for j, ok in ran.items() if ok)


for label, event, given in win_cases:
    ctx = wfx.context(winwf, event, given)
    check(f'build-windows.yml {label}: every job runs', windows_jobs(ctx), all_windows)
    env = build['env']
    check(f'build-windows.yml {label}: SP1_SERVER_REV empty', wfx.env_value(wfx.render(env.get('SP1_SERVER_REV', '<missing>'), ctx)), '')
    check(f'build-windows.yml {label}: SP1_SERVER_GIT empty', wfx.env_value(wfx.render(env.get('SP1_SERVER_GIT', '<missing>'), ctx)), '')
ctx = wfx.context(winwf, 'workflow_dispatch', {'sp1_server_only': True, 'sp1_server_rev': FORK_REV})
check('build-windows.yml sp1_server_only: only the server jobs', windows_jobs(ctx), ['sp1-server-windows'])
check('build-windows.yml sp1_server_only: SP1_SERVER_REV', wfx.env_value(wfx.render(build['env'].get('SP1_SERVER_REV', '<missing>'), ctx)), FORK_REV)

dwf = wfx.load_yaml(os.path.join(REPO, '.github/workflows/build-docker.yml'))
dstep = next(s for s in dwf['jobs']['build']['steps'] if 'SP1_SERVER_REV' in (s.get('env') or {}))
for label, event, given in [('push', 'push', None), ('pull_request', 'pull_request', None),
                            ('workflow_dispatch defaults', 'workflow_dispatch', {}),
                            ('workflow_call', 'workflow_call', {'retention_days': 14})]:
    ctx = wfx.context(dwf, event, given)
    for k in ('SP1_SERVER_REV', 'SP1_SERVER_GIT'):
        check(f'build-docker.yml {label}: {k} empty', wfx.env_value(wfx.render(dstep['env'][k], ctx)), '')
ctx = wfx.context(dwf, 'workflow_dispatch', {'sp1_server_rev': FORK_REV, 'sp1_server_git': 'https://github.com/x/sp1'})
check('build-docker.yml dispatch: SP1_SERVER_REV', wfx.env_value(wfx.render(dstep['env']['SP1_SERVER_REV'], ctx)), FORK_REV)
check('build-docker.yml dispatch: SP1_SERVER_GIT', wfx.env_value(wfx.render(dstep['env']['SP1_SERVER_GIT'], ctx)), 'https://github.com/x/sp1')
for k in ('SP1_SERVER_REV', 'SP1_SERVER_GIT'):
    check(f'build-docker.yml: {k} only as a build-arg when set', f'${{{k}:+--build-arg {k}="${k}"}}' in dstep['run'], True)
check('build-docker.yml: a check never writes the cache', 'WRITE=false' in dstep['run'], True)

# --------------------------------------------------------------------------- 4. sp1-fork-check.sh
tool = os.path.join(HERE, 'sp1-fork-check.sh')


def sh(*args, cwd=None):
    return subprocess.run(['bash', tool, *args], capture_output=True, text=True, cwd=cwd)


check('no mode: usage, exit 2', sh().returncode, 2)
check('unknown backend: exit 2', sh('--rev', FORK_REV, '--only', 'metal', 'ci').returncode, 2)
check('short --rev without --fork: exit 2', sh('--rev', 'abc', 'ci').returncode, 2)
check('unknown option: exit 2', sh('--bogus', 'ci').returncode, 2)
p = sh('--rev', FORK_REV, '--only', 'cuda,sycl', '--ref', 'item/C1', 'ci')
check('ci print: exit 0', p.returncode, 0)
check('ci print: Docker targets', f"-f targets=dist-sp1-server\\ dist-sp1-server-sycl -f sp1_server_rev={FORK_REV}" in p.stdout, True)
check('ci print: Windows vendors', '-f build_nvidia=true -f build_amd=false -f build_intel=true' in p.stdout, True)
check('ci print: Windows server only', '-f sp1_server_only=true' in p.stdout, True)
check('ci print: no sp1_server_git without --git', 'sp1_server_git' in p.stdout, False)

with tempfile.TemporaryDirectory() as tmp:
    src = os.path.join(tmp, 'src')
    env = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@t', GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@t')

    def git(*a, cwd=src):
        return subprocess.run(['git', *a], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()
    os.mkdir(src)
    git('init', '-q')
    for i in range(3):
        with open(os.path.join(src, 'f'), 'w') as f:
            f.write(f'{i}\n')
        git('add', 'f')
        git('commit', '-q', '-m', f'c{i}')
    shallow = os.path.join(tmp, 'shallow')
    git('clone', '-q', '--depth', '1', 'file://' + src, shallow, cwd=tmp)
    check('test fixture: shallow', git('rev-parse', '--is-shallow-repository', cwd=shallow), 'true')
    head = git('rev-parse', 'HEAD', cwd=shallow)
    work = os.path.join(tmp, 'work')
    p = sh('--fork', shallow, '--work', work, '--prepare-only', 'linux', cwd=tmp)
    check('prepare-only on a shallow clone: exit 0', p.returncode, 0)
    check('prepare-only: no --out directory made', os.path.exists(os.path.join(tmp, 'sp1-fork-check')), False)
    mirror = os.path.join(work, 'sp1.git')
    snap = git('rev-parse', 'refs/heads/sp1-fork-check', cwd=mirror)
    check('snapshot: same tree', git('rev-parse', snap + '^{tree}', cwd=mirror), git('rev-parse', 'HEAD^{tree}', cwd=shallow))
    check('snapshot: no parent', git('rev-list', '--count', snap, cwd=mirror), '1')
    check('snapshot: names the commit', head in git('log', '-1', '--format=%s', snap, cwd=mirror), True)
    check('snapshot: borrows nothing', os.path.exists(os.path.join(mirror, 'objects/info/alternates')), False)
    clone = os.path.join(tmp, 'clone')
    git('clone', '-q', 'file://' + mirror, clone, cwd=tmp)
    check('snapshot: clones on its own', open(os.path.join(clone, 'f')).read(), '2\n')
    p = sh('--fork', shallow, '--work', work, '--prepare-only', 'linux', cwd=tmp)
    check('prepare-only again: the same snapshot', git('rev-parse', 'refs/heads/sp1-fork-check', cwd=mirror), snap)
    p = sh('--fork', shallow, '--work', work, '--dry-run', '--only', 'hip', 'linux', cwd=tmp)
    check('linux dry-run: exit 0', p.returncode, 0)
    check('linux dry-run: the HIP target only', ('--target dist-sp1-server-hip' in p.stdout, '--target dist-sp1-server ' in p.stdout), (True, False))
    check('linux dry-run: the local repository', '--build-arg SP1_SERVER_GIT=file:///sp1-fork/sp1.git' in p.stdout, True)
    check('linux dry-run: amd64', '--platform linux/amd64' in p.stdout, True)
    p = sh('--fork', shallow, '--work', work, '--rev', 'no-such-ref', '--prepare-only', 'linux', cwd=tmp)
    check('linux: unknown --rev, exit 2', p.returncode, 2)
    shutil.rmtree(work)

print(f'test-sp1-fork-check: {passed} passed, {failed} failed')
sys.exit(1 if failed else 0)
