#!/usr/bin/env python3
"""Check profile resolution and the project and reference dependency closures."""
import subprocess
import sys


def resolve(command, profile, tags, *keep):
    return subprocess.run(['python3', '-I', 'tools/features.py', command, profile, tags, *keep],
                          text=True, capture_output=True)


def omitted(command, profile, tags, *keep):
    result = resolve(command, profile, tags, *keep)
    if result.returncode:
        sys.exit(result.stderr)
    return set(result.stdout.split())


def require(condition, details):
    if not condition:
        sys.exit(f"{details}. Check tools/profiles.txt and the dependency overrides in tools/features.py.")


require(not omitted('omit', '', ''), 'The max project build omits tags')
require(not omitted('reference-omit', '', ''), 'The max reference build omits tags')
ROUTES = {'advertiseroutes', 'advertiseexitnode'}
for profile, tags, kept in [('', 'netstack', {'ssh'}), ('', 'c2n', {'ssh', 'bird'} | ROUTES),
                            ('balanced', '', {'ssh'} | ROUTES)]:
    project = omitted('omit', profile, tags)
    reference = omitted('reference-omit', profile, tags)
    require(reference - project == kept and not project - reference,
            f"{profile or 'max'} with OMIT={tags or '(empty)'} keeps {sorted(reference - project)}, "
            f"expected {sorted(kept)}. Extra project omissions: {sorted(project - reference)}")
balanced = omitted('omit', 'balanced', '')
missing = {'netstack', 'serve', 'outboundproxy', 'gro', 'c2n', 'taildrop'} - balanced
require(not missing, f"The balanced profile must omit {sorted(missing)}")
require('ssh' in omitted('omit', 'balanced', 'ssh'), 'OMIT=ssh must disable balanced SSH')
require(omitted('omit', 'balanced', 'ssh', 'taildrop') == (balanced - {'taildrop'}) | {'ssh'},
        'KEEP=taildrop must restore only Taildrop alongside OMIT=ssh')
require(omitted('omit', 'balanced', '', 'serve,netstack') ==
        balanced - {'serve', 'netstack', 'gro', 'outboundproxy', 'webclient'},
        'KEEP=serve,netstack must restore netstack and the tags that depend on it')
for omit, keep, message in [
    ('taildrop', 'taildrop', 'tag(s) in both KEEP and OMIT: taildrop'),
    ('', 'nosuchtag', 'unknown KEEP tag(s) nosuchtag'),
    ('', 'serve', 'KEEP=serve requires netstack; add netstack to KEEP'),
]:
    result = resolve('omit', 'balanced', omit, keep)
    require(result.returncode != 0 and not result.stdout and message in result.stderr,
            f'KEEP={keep} OMIT={omit} must report {message!r}, got {result.stderr.strip()!r}')
print('feature profile resolution and dependency closures passed')
