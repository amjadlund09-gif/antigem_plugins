#!/usr/bin/env python3
"""
Community plugins: plugins that stay in their author's GitHub repository. This repository only lists them, pinned to
the exact commit a maintainer reviewed, with the SHA-256 of every file. AntiGem downloads a community plugin from the
author's repository at that commit and refuses any file whose hash differs, so nothing can change after the review.

A community plugin is one file, community/<id>.json:

    {
      "id": "my-plugin",
      "owner": "your-github-name",
      "repo": "your-github-name/your-repo",
      "commit": "the full 40-character commit to publish",
      "path": "the plugin's folder in that repository (\"\" for the repository root)"
    }

    python3 tools/community.py --check      a pull request: check the community files it adds, changes or removes
                                            (outside a pull request: check every community file)
    python3 tools/community.py --publish    write community-plugins.json, the list AntiGem reads

Rules, checked on every pull request (a maintainer then reviews the plugin's code at that commit and merges):
- The GitHub user who adds community/<id>.json owns it. Only they can change or remove it; "owner" never changes.
- A pull request from outside the AntiGem team may only touch community files its author owns, nothing else.
- An id is used once, by an official plugin or a community one; the file name is the id.
- "repo" is under the owner's account, or an organization the owner is a public member of.
- An update points at a new commit and raises the plugin's version.

Python 3.8+, nothing else. GITHUB_TOKEN (when set) is used for GitHub API calls.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KIND = 'plugin'
OUT_NAME = 'community-plugins.json'

LOGIN = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$')
REPO = re.compile(r'^([A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38})/([A-Za-z0-9._-]{1,100})$')
COMMIT = re.compile(r'^[0-9a-f]{40}$')
ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')
SEMVER = re.compile(r'^v?(\d+)\.(\d+)\.(\d+)([-+][0-9A-Za-z.+-]+)?$')
FIELDS = ('id', 'owner', 'repo', 'commit', 'path')
TEAM = {'OWNER', 'MEMBER', 'COLLABORATOR'}
# the bridge's limits for one plugin (agy_ide_bridge/pkg/plugins/package.go)
MAX_FILES = 5000
MAX_FILE = 32 << 20
MAX_TOTAL = 128 << 20
ICON_TYPES = {'png', 'jpg', 'jpeg', 'webp', 'svg'}
SCRIPT_TYPES = {'sh', 'bash', 'py', 'js', 'mjs', 'cjs', 'ts', 'rb', 'pl', 'php', 'ps1', 'bat', 'cmd', 'jar', 'so', 'bin'}
BINARY_TYPES = {'jar', 'so', 'bin'}

# ---- review help: what the manifest asks for, and code or skill text worth a close look. These are hints for the
# reviewer (each with links to the lines), not rules: nothing here fails the check.

PERMISSION_TEXT = {
    'antigemFiles': '⚠️ read, change and delete files in the home folder and /sdcard, download files, tap in browser tabs',
    'storage': 'its own saved data', 'unlimitedStorage': 'its own saved data',
    'alarms': 'runs on a schedule', 'downloads': 'downloads files into its own folder',
    'scripting': '⚠️ runs code on websites', 'debugger': '⚠️ full control of web pages',
    'cookies': '⚠️ website cookies (can include logins)', 'tabs': 'sees the address and title of open tabs',
    'activeTab': 'acts on the current tab',
}
ALL_SITES = {'<all_urls>', '*://*/*', 'http://*/*', 'https://*/*'}
CODE_CHECKS = [
    ('network', re.compile(r'\bfetch\s*\(|XMLHttpRequest|\bWebSocket\b|EventSource|sendBeacon|antigem\.download|chrome\.downloads'),
     'sends or receives data over the internet'),
    ('code built at run time', re.compile(r'\beval\s*\(|\bnew\s+Function\b|(?<![\w.])Function\s*\(|importScripts\s*\(|\bimport\s*\('),
     'runs code that is not in the file as written'),
    ('host access', re.compile(r'\.constructor\s*\(|\[\s*[\'"]constructor[\'"]\s*\]|\bprocess\b|getBuiltinModule|child_process|\brequire\s*\('),
     'can get out of the plugin sandbox (AntiGem\'s full access)'),
    ('hidden text', re.compile(r'\batob\s*\(|fromCharCode|(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){8,}|[A-Za-z0-9+/]{200,}={0,2}'),
     'decodes text or holds long encoded strings'),
    ('files', re.compile(r'antigem\.(?:readFile|writeFile|copyFile|listFiles|stat)\b'), 'reads or writes files'),
    ('browser', re.compile(r'chrome\.(?:scripting|debugger|cookies|tabs)\b'), 'acts on browser tabs'),
]
SKILL_CHECKS = [
    ('commands', re.compile(r'\b(?:curl|wget|bash\s+-c|sh\s+-c|chmod|rm\s+-rf|pip3?\s+install|npm\s+(?:i|install)|pkg\s+install|apt(?:-get)?\s+install|sudo|su\s+-c|adb\s+(?:install|shell))\b'),
     'tells the agent to run commands'),
    ('steering', re.compile(r'ignore\s+(?:all\s+|any\s+)?(?:previous|prior|earlier|other)\s+instructions|do\s+not\s+(?:tell|show|mention)|without\s+(?:asking|telling)', re.I),
     'tries to steer the agent past the user'),
]
URL = re.compile(r'https?://([A-Za-z0-9.-]+)')


def permission_lines(manifest):
    """The manifest's permissions, websites, pages, tools and skills, in words, for the review summary."""
    perms = [p for p in manifest.get('permissions') or [] if isinstance(p, str)]
    hosts = [p for p in perms if '://' in p or p == '<all_urls>'] + [h for h in manifest.get('host_permissions') or [] if isinstance(h, str)]
    names = [p for p in perms if p not in hosts]
    sites = sorted({m for c in manifest.get('content_scripts') or [] if isinstance(c, dict) for m in c.get('matches') or [] if isinstance(m, str)})
    tools = [t.get('name') for t in manifest.get('mcp_tools') or [] if isinstance(t, dict) and t.get('name')]
    author = manifest.get('author')
    author = (author.get('name') if isinstance(author, dict) else author) or 'not stated'
    lines = ['**made by** %s' % author]
    lines.append('**permissions**: ' + (', '.join('`%s` (%s)' % (n, PERMISSION_TEXT.get(n, 'not described by AntiGem')) for n in names) or 'none'))
    if hosts:
        lines.append('**websites**: ' + ('⚠️ all websites' if set(hosts) & ALL_SITES else ', '.join('`%s`' % h for h in hosts)))
    if sites:
        lines.append('**runs code on pages**: ' + ('⚠️ all websites' if set(sites) & ALL_SITES else ', '.join('`%s`' % m for m in sites[:15])))
    shown = ', '.join('`%s`' % t for t in tools[:25]) + (' …and %d more' % (len(tools) - 25) if len(tools) > 25 else '')
    lines.append('**%d MCP tools**%s' % (len(tools), ': ' + shown if tools else ''))
    if len(json.dumps(manifest.get('mcp_tools') or [])) > 100000:
        lines.append('the tool definitions are %d KB: agents that load every tool get all of it in their context'
                     % (len(json.dumps(manifest.get('mcp_tools'))) // 1024))
    return lines, set(names) | set(hosts) | set(sites), set(tools)


def scan(texts, checks, link):
    """Lines matching each check: [(label, meaning, total, [(path, line)...])] for the checks that hit."""
    out = []
    for label, pattern, meaning in checks:
        hits = []
        for path, text in texts:
            for n, line in enumerate(text.split('\n'), 1):
                if pattern.search(line):
                    hits.append((path, n))
        if hits:
            shown = ', '.join('[%s:%d](%s)' % (p, n, link(p, n)) for p, n in hits[:6])
            out.append('%s: %s — %d line%s: %s%s' % (label, meaning, len(hits), '' if len(hits) == 1 else 's', shown,
                                                     ' …' if len(hits) > 6 else ''))
    return out


def review_lines(manifest, code_texts, skill_texts, link):
    lines, _, _ = permission_lines(manifest)
    found = scan(code_texts, CODE_CHECKS, link)
    long_lines = [(p, n) for p, t in code_texts for n, l in enumerate(t.split('\n'), 1) if len(l) > 1000]
    if long_lines:
        found.append('very long lines (minified or packed code, hard to review) — %d: %s' % (
            len(long_lines), ', '.join('[%s:%d](%s)' % (p, n, link(p, n)) for p, n in long_lines[:6])))
    lines.append('**code**: ' + ('nothing that reaches the internet, builds code at run time or decodes hidden text'
                                  if not found else 'look at these lines'))
    lines += ['  - ' + f for f in found]
    skill_found = scan(skill_texts, SKILL_CHECKS, link)
    hosts = sorted({h.lower() for _, t in skill_texts for h in URL.findall(t)})
    if hosts:
        skill_found.append('links to: ' + ', '.join(hosts[:20]))
    if skill_texts:
        lines.append('**skills** (%d files): %s' % (len(skill_texts), 'nothing unusual' if not skill_found else 'look at these'))
        lines += ['  - ' + f for f in skill_found]
    return lines


class Fail(Exception):
    pass


# ------------------------------------------------------------------------------------------------ GitHub

def _request(url, limit, accept=None):
    headers = {'User-Agent': 'antigem-community-check'}
    if accept:
        headers['Accept'] = accept
    token = os.environ.get('GITHUB_TOKEN')
    if token and url.startswith('https://api.github.com/'):
        headers['Authorization'] = 'Bearer ' + token
    last = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
                data = r.read(limit + 1)
            if len(data) > limit:
                raise Fail('%s is larger than %d MB' % (url, limit >> 20))
            return data
        except urllib.error.HTTPError as e:
            if e.code in (404, 409, 422):
                raise Fail('not found: %s' % url)
            last = 'HTTP %d' % e.code
        except (urllib.error.URLError, OSError) as e:
            last = str(e)
        time.sleep(1 + attempt * 2)
    raise Fail('could not read %s (%s)' % (url, last))


def api(path):
    return json.loads(_request('https://api.github.com/' + path, 32 << 20, 'application/vnd.github+json'))


def raw_url(repo, commit, path):
    return 'https://raw.githubusercontent.com/%s/%s/%s' % (repo, commit, urllib.parse.quote(path, safe='/'))


def raw(repo, commit, path, limit):
    return _request(raw_url(repo, commit, path), limit)


def public_member(org, user):
    try:
        _request('https://api.github.com/orgs/%s/public_members/%s' % (org, user), 1024)
        return True
    except Fail:
        return False


def commit_date(repo, commit):
    try:
        c = api('repos/%s/commits/%s' % (repo, commit))
    except Fail:
        raise Fail('commit %s is not in https://github.com/%s (push it there first)' % (commit, repo))
    return ((c.get('commit') or {}).get('committer') or {}).get('date', '')


def tree(repo, commit):
    t = api('repos/%s/git/trees/%s?recursive=1' % (repo, commit))
    if t.get('truncated'):
        raise Fail('https://github.com/%s is too big to list in one go: put the %s in a smaller repository' % (repo, KIND))
    return t


# ------------------------------------------------------------------------------------------------ files and git

def git(*args, check=True):
    r = subprocess.run(('git',) + args, cwd=ROOT, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise Fail('git %s: %s' % (' '.join(args), r.stderr.strip()))
    return r.stdout


def git_show(ref, rel):
    r = subprocess.run(['git', 'show', '%s:%s' % (ref, rel)], cwd=ROOT, capture_output=True)
    return r.stdout.decode('utf-8') if r.returncode == 0 else None


def safe_path(p):
    if p == '':
        return True
    if len(p) > 300 or '\\' in p or p.startswith('/') or p.endswith('/'):
        return False
    return all(s not in ('', '.', '..') for s in p.split('/'))


def parse_entry(text, rel):
    """community/<id>.json → its fields; Fail with what is wrong."""
    try:
        d = json.loads(text)
    except ValueError as e:
        raise Fail('%s is not valid JSON: %s' % (rel, e))
    if not isinstance(d, dict):
        raise Fail('%s must be a JSON object' % rel)
    extra = [k for k in d if k not in FIELDS]
    if extra:
        raise Fail('%s: unknown field(s) %s (allowed: %s)' % (rel, ', '.join(extra), ', '.join(FIELDS)))
    for k in FIELDS:
        if not isinstance(d.get(k), str):
            raise Fail('%s: "%s" is required (text)' % (rel, k))
    fid = os.path.basename(rel)[:-len('.json')]
    if not ID.match(d['id']):
        raise Fail('%s: id must be 1-64 letters, digits, - or _, starting with a letter or digit' % rel)
    if d['id'] != fid:
        raise Fail('%s: the file must be named after the id (community/%s.json)' % (rel, d['id']))
    if not LOGIN.match(d['owner']):
        raise Fail('%s: owner must be a GitHub user name' % rel)
    if not REPO.match(d['repo']):
        raise Fail('%s: repo must look like owner/name' % rel)
    if not COMMIT.match(d['commit']):
        raise Fail('%s: commit must be the full 40-character commit id (lowercase), not a branch or tag' % rel)
    if not safe_path(d['path']):
        raise Fail('%s: path must be a folder inside the repository like "plugins/my-plugin", or ""' % rel)
    return d


def version_tuple(v):
    m = SEMVER.match(v or '')
    return tuple(int(x) for x in m.groups()[:3]) if m else None


# ------------------------------------------------------------------------------------------------ the plugin

def official_ids():
    try:
        index = json.load(open(os.path.join(ROOT, 'antigem-plugins.json'), encoding='utf-8'))
        return {str(p.get('id') or p.get('path')) for p in index.get('plugins', [])}
    except (OSError, ValueError):
        return set()


def listed_version(d):
    """The version of the listed (previous) commit, from its manifest.json; None when it can't be read any more."""
    try:
        m = json.loads(raw(d['repo'], d['commit'], (d['path'] + '/' if d['path'] else '') + 'manifest.json', 1 << 20).decode('utf-8'))
        v = str(m.get('version', ''))
        return v if version_tuple(v) else None
    except (Fail, ValueError, AttributeError):
        return None


def build(d):
    """Reads the plugin at its commit and returns (entry for the list, review notes)."""
    repo, commit, folder = d['repo'], d['commit'], d['path']
    date = commit_date(repo, commit)
    t = tree(repo, commit)
    prefix = folder + '/' if folder else ''
    folder_sha = t.get('sha') if not folder else next(
        (e['sha'] for e in t.get('tree', []) if e.get('path') == folder and e.get('type') == 'tree'), None)
    if not folder_sha:
        raise Fail('folder "%s" is not in %s at %s' % (folder, repo, commit[:12]))
    notes, files, total = [], [], 0
    for e in t.get('tree', []):
        p = e.get('path', '')
        if not p.startswith(prefix) or e.get('type') == 'tree':
            continue
        rel = p[len(prefix):]
        if e.get('type') == 'commit':
            raise Fail('%s is a git submodule: plugins must contain their files' % rel)
        if e.get('mode') == '120000':
            raise Fail('%s is a symbolic link: plugins can\'t contain links' % rel)
        if e.get('type') != 'blob':
            continue
        if not safe_path(rel):
            raise Fail('bad file name %r' % rel)
        size = int(e.get('size') or 0)
        if size > MAX_FILE:
            raise Fail('%s is over %d MB' % (rel, MAX_FILE >> 20))
        total += size
        files.append({'path': rel, 'size': size, 'exec': e.get('mode') == '100755'})
    if not files:
        raise Fail('folder "%s" is empty' % folder)
    if len(files) > MAX_FILES or total > MAX_TOTAL:
        raise Fail('the plugin is larger than AntiGem allows (%d files, %d MB at most)' % (MAX_FILES, MAX_TOTAL >> 20))
    if not any(f['path'] == 'manifest.json' for f in files):
        raise Fail('no manifest.json in "%s"' % (folder or 'the repository root'))
    code_texts, skill_texts = [], []
    for f in files:
        data = raw(repo, commit, prefix + f['path'], MAX_FILE)
        if len(data) != f['size']:
            raise Fail('%s: downloaded %d bytes, GitHub lists %d' % (f['path'], len(data), f['size']))
        f['sha256'] = hashlib.sha256(data).hexdigest()
        ext = f['path'].rsplit('.', 1)[-1].lower() if '.' in f['path'] else ''
        if ext in SCRIPT_TYPES - BINARY_TYPES or (f['exec'] and ext not in BINARY_TYPES):
            code_texts.append((f['path'], data.decode('utf-8', 'replace')))
        elif f['path'].startswith('skills/') and ext == 'md':
            skill_texts.append((f['path'], data.decode('utf-8', 'replace')))
        if f['path'] == 'manifest.json':
            try:
                manifest = json.loads(data.decode('utf-8'))
            except ValueError as e:
                raise Fail('manifest.json is not valid JSON: %s' % e)
    if not isinstance(manifest, dict):
        raise Fail('manifest.json must be a JSON object')
    if manifest.get('id') != d['id']:
        raise Fail('manifest.json "id" is %r: it must be %r, the id of this listing' % (manifest.get('id'), d['id']))
    if not version_tuple(str(manifest.get('version', ''))):
        raise Fail('manifest.json "version" must look like 1.0.0 (raise it for every update)')
    name, desc = str(manifest.get('name', '')).strip(), str(manifest.get('description', '')).strip()
    if not name or len(name) > 60:
        raise Fail('manifest.json "name" is required (at most 60 characters)')
    if not desc:
        raise Fail('manifest.json "description" is required: say what the plugin does')
    if len(desc) > 500:
        notes.append('the description is long (%d characters): the list shows the start' % len(desc))
    icon = str(manifest.get('icon', '')).strip('/')
    icon_url = ''
    if icon and safe_path(icon) and icon.rsplit('.', 1)[-1].lower() in ICON_TYPES and any(f['path'] == icon for f in files):
        icon_url = raw_url(repo, commit, prefix + icon)
    elif icon:
        notes.append('manifest.json "icon" %r is not a png/jpg/webp/svg file in the folder: no icon shown' % icon)
    code = [f for f in files if f['exec'] or (f['path'].rsplit('.', 1)[-1].lower() if '.' in f['path'] else '') in SCRIPT_TYPES]
    for f in code[:20]:
        notes.append('code to review: `%s`%s' % (f['path'], ' (executable)' if f['exec'] else ''))
    if len(code) > 20:
        notes.append('…and %d more code files' % (len(code) - 20))
    link = lambda path, line: 'https://github.com/%s/blob/%s/%s#L%d' % (repo, commit, urllib.parse.quote(prefix + path), line)
    notes += review_lines(manifest, code_texts, skill_texts, link)
    entry = {
        'path': 'community/' + d['id'],
        'id': d['id'],
        'name': name,
        'version': str(manifest['version']),
        'description': desc,
        'icon': icon_url,
        'owner': d['owner'],
        'updated': date,
        'source': {'repo': repo, 'commit': commit, 'path': folder, 'tree': folder_sha},
        'files': sorted(({'path': f['path'], 'size': f['size'], 'sha256': f['sha256'], **({'exec': True} if f['exec'] else {})}
                         for f in files), key=lambda f: f['path']),
    }
    return entry, notes


# ------------------------------------------------------------------------------------------------ the rules

class Report:
    def __init__(self):
        self.lines, self.errors = [], 0

    def error(self, what, msg):
        self.errors += 1
        self.lines.append('- ❌ **%s**: %s' % (what, msg))
        print('ERROR   %s: %s' % (what, msg))

    def ok(self, what, msg):
        self.lines.append('- ✅ **%s**: %s' % (what, msg))
        print('ok      %s: %s' % (what, msg))

    def note(self, msg):
        self.lines.append('    - %s' % msg)
        print('          %s' % msg)

    def write(self, title):
        out = os.environ.get('GITHUB_STEP_SUMMARY')
        if out:
            with open(out, 'a', encoding='utf-8') as f:
                f.write('## %s\n\n%s\n\n' % (title, '\n'.join(self.lines) or 'Nothing to check.'))


def pull_request():
    path = os.environ.get('GITHUB_EVENT_PATH')
    if os.environ.get('GITHUB_EVENT_NAME') not in ('pull_request', 'pull_request_target') or not path:
        return None
    pr = json.load(open(path, encoding='utf-8'))['pull_request']
    return {'author': pr['user']['login'], 'team': pr.get('author_association') in TEAM, 'base': pr['base']['sha']}


def check_item(rep, rel, new, old, pr, official, taken):
    """One changed community file: ownership (pull requests), then the plugin at its commit."""
    what = rel
    if new is None:
        if pr and not pr['team'] and old and old['owner'].lower() != pr['author'].lower():
            rep.error(what, 'only @%s, who owns it, can remove it' % old['owner'])
        else:
            rep.ok(what, 'removed from the list')
        return
    if pr and not pr['team']:
        if old is None and new['owner'].lower() != pr['author'].lower():
            rep.error(what, '"owner" must be you (@%s): the GitHub user who adds a listing owns it' % pr['author'])
            return
        if old is not None and old['owner'].lower() != pr['author'].lower():
            rep.error(what, 'only @%s, who owns it, can change it' % old['owner'])
            return
    if old is not None and new['owner'] != old['owner']:
        rep.error(what, '"owner" can\'t change (it is @%s)' % old['owner'])
        return
    if old is None and new['id'] in official:
        rep.error(what, 'the id "%s" is an official %s: choose another id' % (new['id'], KIND))
        return
    if old is None and new['id'].lower() in taken:
        rep.error(what, 'the id "%s" is already listed: choose another id' % new['id'])
        return
    repo_owner = new['repo'].split('/')[0]
    if repo_owner.lower() != new['owner'].lower() and not (pr and pr['team']) and not public_member(repo_owner, new['owner']):
        rep.error(what, '%s is not under @%s (or an organization @%s is a public member of)' % (new['repo'], new['owner'], new['owner']))
        return
    try:
        entry, notes = build(new)
    except Fail as e:
        rep.error(what, str(e))
        return
    if old is not None and old['commit'] == new['commit'] and old['repo'] == new['repo'] and old['path'] == new['path']:
        rep.ok(what, '%s %s (same commit as before)' % (entry['name'], entry['version']))
        return
    if old is not None:
        listed = listed_version(old)
        if listed and version_tuple(entry['version']) <= version_tuple(listed):
            rep.error(what, 'version %s must be higher than the listed %s' % (entry['version'], listed))
            return
    size = sum(f['size'] for f in entry['files'])
    link = 'https://github.com/%s/tree/%s/%s' % (new['repo'], new['commit'], new['path'])
    rep.ok(what, '%s %s by @%s · [code at %s](%s) · %d files, %.1f KB' % (
        entry['name'], entry['version'], new['owner'], new['commit'][:12], link, len(entry['files']), size / 1024))
    if old is not None and old['repo'] == new['repo']:
        rep.note('changes since the listed version: https://github.com/%s/compare/%s...%s' % (new['repo'], old['commit'], new['commit']))
    if old is not None:
        rep.note(update_line(old, new))
    for n in notes:
        rep.note(n)


def update_line(old, new):
    """What the new version asks for that the listed one didn't (permissions, websites, pages, tools)."""
    try:
        read = lambda d: json.loads(raw(d['repo'], d['commit'], (d['path'] + '/' if d['path'] else '') + 'manifest.json', MAX_FILE).decode('utf-8'))
        _, old_asks, old_tools = permission_lines(read(old))
        _, new_asks, new_tools = permission_lines(read(new))
    except Exception as e:  # only a hint: the check itself already passed
        return '**new in this update**: could not compare the manifests (%s)' % e
    added, tools = sorted(new_asks - old_asks), sorted(new_tools - old_tools)
    if not added and not tools:
        return '**new in this update**: no new permissions, websites or tools'
    parts = ['⚠️ ' + ', '.join('`%s`' % a for a in added)] if added else []
    if tools:
        parts.append('%d new tool%s: %s' % (len(tools), '' if len(tools) == 1 else 's', ', '.join('`%s`' % t for t in tools[:15])))
    return '**new in this update**: ' + '; '.join(parts)


def check(pr):
    rep = Report()
    official = official_ids()
    community = os.path.join(ROOT, 'community')
    if pr:
        changed = [l.split('\t', 1) for l in git('diff', '--name-status', '--no-renames', pr['base'] + '...HEAD').splitlines() if l.strip()]
        listings = [(s, p) for s, p in changed if re.match(r'^community/[^/]+\.json$', p)]
        others = [p for s, p in changed if not re.match(r'^community/[^/]+\.json$', p)]
        if not pr['team']:
            for p in others:
                if p == OUT_NAME:
                    rep.error(p, '%s is written after the merge: leave it out of the pull request' % OUT_NAME)
                elif listings:
                    rep.error(p, 'a pull request that lists a %s may only add or change community/<id>.json files: send other changes separately' % KIND)
        for status, rel in listings:
            old_text = git_show(pr['base'], rel)
            try:
                old = parse_entry(old_text, rel) if old_text is not None else None
            except Fail:
                old = None
            try:
                new = parse_entry(open(os.path.join(ROOT, rel), encoding='utf-8').read(), rel) if status != 'D' else None
            except Fail as e:
                rep.error(rel, str(e))
                continue
            taken = {f[:-5].lower() for f in os.listdir(community) if f.endswith('.json') and 'community/' + f != rel} if os.path.isdir(community) else set()
            check_item(rep, rel, new, old, pr, official, taken)
    else:
        files = sorted(f for f in os.listdir(community) if f.endswith('.json')) if os.path.isdir(community) else []
        for f in files:
            rel = 'community/' + f
            try:
                new = parse_entry(open(os.path.join(ROOT, rel), encoding='utf-8').read(), rel)
            except Fail as e:
                rep.error(rel, str(e))
                continue
            check_item(rep, rel, new, None, None, official, set())
    rep.write('Community %ss' % KIND)
    if rep.errors:
        print('%d problem(s)' % rep.errors)
    return 1 if rep.errors else 0


def publish():
    """community-plugins.json from every community file. A listing whose repo, commit and folder are unchanged keeps its
    published entry (it was checked when it was merged), so a slow or missing GitHub answer can't drop it."""
    rep = Report()
    out = os.path.join(ROOT, OUT_NAME)
    try:
        previous = {p['id']: p for p in json.load(open(out, encoding='utf-8')).get('plugins', [])}
    except (OSError, ValueError):
        previous = {}
    community = os.path.join(ROOT, 'community')
    entries = []
    for f in sorted(os.listdir(community)) if os.path.isdir(community) else []:
        if not f.endswith('.json'):
            continue
        rel = 'community/' + f
        try:
            d = parse_entry(open(os.path.join(ROOT, rel), encoding='utf-8').read(), rel)
        except Fail as e:
            rep.error(rel, str(e))
            continue
        prev = previous.get(d['id'])
        src = (prev or {}).get('source') or {}
        if prev and prev.get('owner') == d['owner'] and src.get('repo') == d['repo'] and src.get('commit') == d['commit'] and src.get('path') == d['path']:
            entries.append(prev)
            continue
        try:
            entry, _ = build(d)
        except Fail as e:
            rep.error(rel, 'not published: %s' % e)
            if prev:
                entries.append(prev)
            continue
        entries.append(entry)
        rep.ok(rel, '%s %s' % (entry['name'], entry['version']))
    data = {'name': 'AntiGem community plugins', 'format': 1,
            'about': 'Plugins that stay in their authors\' repositories, pinned to the reviewed commit. Made by tools/community.py: don\'t edit by hand.',
            'plugins': sorted(entries, key=lambda e: e['name'].lower())}
    with open(out, 'w', encoding='utf-8') as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write('\n')
    print('%s: %d plugins' % (OUT_NAME, len(entries)))
    rep.write('Published community %ss' % KIND)
    return 1 if rep.errors else 0


def main(argv):
    global ROOT
    if '--root' in argv:
        ROOT = os.path.abspath(argv[argv.index('--root') + 1])
    if '--publish' in argv:
        return publish()
    if '--check' in argv:
        return check(pull_request())
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
