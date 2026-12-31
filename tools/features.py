#!/usr/bin/env python3
"""Resolve ts_omit feature tags, as feature/featuretags declares them, for the build.

profile NAME        print the profile NAME names, resolving the old names router and full.
omit PROFILE OMIT [KEEP]  subtract KEEP from the profile, add OMIT, then omit every tag
                          that depends on an omitted tag. Reject invalid requests.
reference-omit PROFILE OMIT [KEEP]  the reference closure, without project overrides.
files TAGS          print the path patterns that omitting TAGS leaves out of the build.
macros              check that every UTS_OMIT_* macro under src/ and test/, and every
                    tools/featurefiles.txt row, names a known tag.
profile-names       list the profiles recognized by make size.
singles             one tag per distinct effect of omitting a single tag, for omit-builds.
--refresh/--check   regenerate or compare tools/featuretags.txt with the pinned reference.
"""
import json
from pathlib import Path
import re
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parent))

from tables import read_table, table_rows

TAGS = Path('tools/featuretags.txt')
PROFILES = Path('tools/profiles.txt')
FILES = Path('tools/featurefiles.txt')
# Owner decisions: TUN-mode SSH uses conn's kernel backend and port-22 rewrite,
# so the router keeps SSH without the reference's netstack dependency; and SSH
# needs c2n only for its /ssh/usernames handler, and route advertisement only for
# the /echo probe control sends HA subnet routers, so the router keeps SSH, subnet
# routes and exit node advertisement without c2n.
PROJECT_DEPENDENCY_OVERRIDES = {'ssh': {'netstack', 'c2n'}, 'advertiseroutes': {'c2n'}}
# The tiers' names before they became resource tiers (docs/TIERS.md).
PROFILE_ALIASES = {'router': 'balanced', 'full': 'max'}


def file_rows():
    """(line, tags, pattern) for each pattern in FILES: it leaves the build when every one of
    tags is omitted."""
    return [(number, tuple(name.strip().split('+')), pattern)
            for number, name, _, fields in table_rows(FILES) for pattern in fields]


def files(tags):
    omitted = set(tags.split())
    print(' '.join(pattern for _, need, pattern in file_rows() if omitted.issuperset(need)))


def closure(omit, deps, reference=False, keep=(), profile=""):
    """Omit every tag that needs an omitted tag, and reject dropping a kept tag."""
    if not reference:
        deps = {tag: set(needs) - PROJECT_DEPENDENCY_OVERRIDES.get(tag, set())
                for tag, needs in deps.items()}
        # The router SSH server uses the kernel datapath and Linux login facilities.
        if profile == 'balanced':
            deps['ssh'].discard('dbus')
    out = set(omit)
    while True:
        more = {tag for tag, needs in deps.items() if out.intersection(needs)} - out
        if not more:
            return sorted(out)
        blocked = min(more.intersection(keep), default=None)
        if blocked:
            dependency = min(out.intersection(deps[blocked]))
            sys.exit(f'KEEP={blocked} requires {dependency}; add {dependency} to KEEP '
                     'and remove it from OMIT if listed')
        out |= more


def canonical(profile):
    """The profile's current name; exit if PROFILES does not define it."""
    profile = PROFILE_ALIASES.get(profile, profile)
    profiles = read_table(PROFILES)
    if profile and profile not in profiles:
        sys.exit(f'unknown PROFILE {profile!r}; {PROFILES} defines {", ".join(profiles)}')
    return profile


def omit(profile, omit_words, keep_words='', *, reference=False):
    deps, profiles = read_table(TAGS), read_table(PROFILES)
    profile = canonical(profile)
    profile_tags = profiles.get(profile, [])
    asked = omit_words.replace(',', ' ').split()
    kept = keep_words.replace(',', ' ').split()
    for switch, tags in [('OMIT', profile_tags + asked), ('KEEP', kept)]:
        unknown = [tag for tag in tags if tag not in deps]
        if unknown:
            sys.exit(f'unknown {switch} tag(s) {", ".join(unknown)}; {TAGS} lists the reference tags')
    overlap = sorted(set(kept).intersection(asked))
    if overlap:
        sys.exit(f'tag(s) in both KEEP and OMIT: {", ".join(overlap)}')
    omitted = (set(profile_tags) - set(kept)).union(asked)
    print(' '.join(closure(omitted, deps, reference=reference, keep=kept, profile=profile)))


def uses():
    """(file:line, tag) for each UTS_OMIT_<TAG> in src/ and test/ and each tag of FILES:
    everywhere the build reacts to an omitted tag."""
    found = []
    for path in sorted(Path('src').rglob('*.[ch]')) + sorted(Path('test').rglob('*.[ch]')):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            found += [(f'{path}:{n}', m.lower()) for m in re.findall(r'\bUTS_OMIT_(\w+)', line)]
    found += [(f'{FILES}:{n}', tag) for n, tags, _ in file_rows() for tag in tags]
    return found


def macros():
    known = read_table(TAGS)
    bad = [f'{where}: {tag}' for where, tag in uses() if tag not in known]
    if bad:
        sys.exit(f'Unknown feature tags; use UTS_OMIT_<TAG> or a {FILES} row for a tag in '
                 f'{TAGS}:\n' + '\n'.join(bad))
    print(f'feature macros name known tags ({len(known)} tags)')


def singles():
    """One tag for each distinct effect of omitting a single tag. A tag whose closure meets
    nothing the build reacts to (macros, sources, CLI patches) builds exactly like full."""
    deps = read_table(TAGS)
    reacts = {tag for _, tag in uses()} | set(json.loads(Path('docs/cli-omit.json').read_text()))
    effects = {}
    for tag in sorted(deps):
        effect = frozenset(closure([tag], deps)) & reacts
        if effect:
            effects.setdefault(effect, tag)
    print(' '.join(effects.values()))


def reference():
    work = Path('build/featuretags-export').resolve()
    work.mkdir(parents=True, exist_ok=True)
    main = work / 'main.go'
    main.write_text('package main\nimport ("encoding/json"; "os"; "tailscale.com/feature/featuretags")\n'
                    'func main(){json.NewEncoder(os.Stdout).Encode(featuretags.Features)}\n')
    features = json.loads(subprocess.run(['go', 'run', '-C', '/src/tailscale', str(main)],
                                         check=True, capture_output=True).stdout)
    lines = ['# Generated by tools/features.py --refresh from the pinned featuretags.go.',
             '# tag: the tags it requires. "cli" is opt-in in the reference and never omitted.']
    lines += [f'{tag}: {" ".join(meta["Deps"] or [])}'.rstrip()
              for tag, meta in sorted(features.items()) if tag != 'cli']
    return '\n'.join(lines) + '\n'


def main():
    args = sys.argv[1:]
    if args[:1] == ['profile'] and len(args) == 2:
        print(canonical(args[1]))
    elif args[:1] in (['omit'], ['reference-omit']) and len(args) in (3, 4):
        omit(*args[1:], reference=args[0] == 'reference-omit')
    elif args[:1] == ['files'] and len(args) == 2:
        files(args[1])
    elif args == ['macros']:
        macros()
    elif args == ['profile-names']:
        print(' '.join(name for _, name, separator, _ in table_rows(PROFILES, comments=False)
                       if separator and re.fullmatch(r'[a-z0-9_]*', name)))
    elif args == ['singles']:
        singles()
    elif args == ['--refresh']:
        TAGS.write_text(reference())
    elif args == ['--check']:
        if TAGS.read_text() != reference():
            sys.exit(f'{TAGS} is stale; run tools/dev python3 -I tools/features.py --refresh')
        print(f'{TAGS} matches the pinned featuretags.go')
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
