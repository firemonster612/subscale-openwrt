#!/usr/bin/env python3
"""Capture pinned Linux CLI documentation, or generate its compact C catalogue."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))
import features
from tables import read_table
from zstd_frame import compress

SOURCE = Path('docs/cli-reference.json')
# Per ts_omit tag: what the reference built with that tag (and the tags that require it)
# removes from or changes in the command tree. `null` marks a tag the reference cannot build.
OMIT_SOURCE = Path('docs/cli-omit.json')


def run(args):
    return subprocess.run(args, check=True, capture_output=True).stdout.decode()


def export_overlay():
    return json.dumps({'Replace': {'/src/tailscale/cmd/tailscale/cli/subscale_export.go':
                                   str(Path('tools/cli-export.go').resolve())}})


def export(tags=(), *, app_cap_runes=False):
    """The pinned ffcli tree, built with ts_omit_ tags for tags."""
    work = Path('build/cli-export')
    work.mkdir(parents=True, exist_ok=True)
    main, overlay = work / 'main.go', work / 'overlay.json'
    files = {main: 'package main\nimport "tailscale.com/cmd/tailscale/cli"\nfunc main(){cli.ExportCLI()}\n',
             overlay: export_overlay()}
    # Parallel exports share these files: rewriting one under a running build breaks it.
    for path, text in files.items():
        if not path.exists() or path.read_text() != text:
            path.write_text(text)
    build = ['-tags', ','.join('ts_omit_' + t for t in tags)] if tags else []
    env = ['env', 'SUBSCALE_CLI_APP_CAP_RUNES=1'] if app_cap_runes else []
    doc = json.loads(run([*env, 'go', 'run', '-C', '/src/tailscale', *build, '-overlay',
                          str(overlay.resolve()), str(main.resolve())]))
    return (doc['Commands'], doc['AppCapRunes']) if app_cap_runes else doc['Commands']


def patch(full, omitted):
    """The difference between two exports: removed commands (None), and per remaining
    command the removed flag names and the replaced fields."""
    after = {c['Path']: c for c in omitted}
    assert set(after) <= {c['Path'] for c in full}, 'omitting a feature added a command'
    out = {}
    for c in full:
        o = after.get(c['Path'])
        if o is None:
            out[c['Path']] = None
            continue
        names = [f['Name'] for f in o['Flags'] or []]
        kept = [f for f in c['Flags'] or [] if f['Name'] in names]
        assert kept == (o['Flags'] or []), f'omitting a feature changed a flag of {c["Path"]}'
        change = {k: v for k, v in o.items() if k not in ('Flags', 'Path') and c[k] != v}
        if len(kept) < len(c['Flags'] or []):
            change['RemoveFlags'] = [f['Name'] for f in c['Flags'] if f['Name'] not in names]
        if change:
            out[c['Path']] = change
    return out


def capture_omit(full):
    deps = read_table(features.TAGS)
    def one(tag):
        try:
            return tag, patch(full, export(features.closure([tag], deps, reference=True)))
        except subprocess.CalledProcessError:
            return tag, None
    with ThreadPoolExecutor(8) as pool:
        return {tag: p for tag, p in pool.map(one, sorted(deps)) if p != {}}


def apply(commands, patches, tags):
    """The tree with each omitted tag's patch applied."""
    out = []
    for c in commands:
        c = dict(c)
        for tag in tags:
            change = (patches.get(tag) or {}).get(c['Path'], {})
            if change is None:
                break
            removed = change.get('RemoveFlags', [])
            c.update({k: v for k, v in change.items() if k != 'RemoveFlags'})
            c['Flags'] = [f for f in c['Flags'] or [] if f['Name'] not in removed]
        else:
            out.append(c)
    return out


def capture():
    commands, runes = export(app_cap_runes=True)
    scripts = {}
    for shell in ('bash', 'zsh', 'fish', 'powershell'):
        scripts[shell] = run(['/opt/ref/tailscale', 'completion', shell])
    return {'commands': commands,
            'appCapRunes': runes, 'scripts': scripts, 'licenses': run(['/opt/ref/tailscale', 'licenses']),
            'version': run(['/opt/ref/tailscale', 'version'])}


# Value types, by the Go type the export reports, as base/flag.h names them.
TYPES = {'bool': 'FLAG_BOOL', 'string': 'FLAG_STRING', 'int': 'FLAG_INT', 'int64': 'FLAG_INT',
         'uint': 'FLAG_UINT', 'time.Duration': 'FLAG_DURATION', 'flag.funcValue': 'FLAG_STRING',
         '*jsonoutput.Format': 'FLAG_FORMAT', '*jsonoutput.formatBool': 'FLAG_FORMAT_BOOL',
         '*jsonoutput.SchemaVersion': 'FLAG_SCHEMA', 'cli.notFalseVar': 'FLAG_TRUE',
         '*cli.bgBoolFlag': 'FLAG_BG', '*cli.onConflict': 'FLAG_CONFLICT',
         # Validation belongs to the deferred serve phase; see docs/parity/cli.md.
         '*cli.serviceNameFlag': 'FLAG_STRING', '*cli.acceptAppCapsFlag': 'FLAG_STRING'}
BOOL_SYNTAX = {'FLAG_BOOL', 'FLAG_TRUE', 'FLAG_BG', 'FLAG_SCHEMA', 'FLAG_FORMAT_BOOL'}
# Members of union cli_flag_value, checked by CLI_FLAG_TYPE in each generated row.
VALUE_MEMBERS = {'FLAG_BOOL': 'b', 'FLAG_TRUE': 'b', 'FLAG_BG': 'b',
                 'FLAG_STRING': 's', 'FLAG_CONFLICT': 's', 'FLAG_SCHEMA': 's',
                 'FLAG_INT': 'i', 'FLAG_DURATION': 'i', 'FLAG_UINT': 'u',
                 'FLAG_FORMAT': 's', 'FLAG_FORMAT_BOOL': 's'}
HIDDEN = 'HIDDEN: '
COLD_BASE = 49152


def unquote_usage(usage):
    """flag.UnquoteUsage's usage text: the first back-quoted name loses its quotes."""
    i = usage.find('`')
    j = usage.find('`', i + 1) if i >= 0 else -1
    return usage[:i] + usage[i + 1:j] + usage[j + 1:] if j >= 0 else usage


def generate_dispatch(paths, destination):
    """Map CLI_COMMANDS string literals to constant indices in the filtered catalogue."""
    rows = ['/* Generated command indices, owned by cli_frame.c. */',
            f'#define CLI_DISPATCH_COUNT {len(paths)}', '#define CLI_COMMAND_INDEX(path) ( \\']
    for index, path in enumerate(paths):
        below_root = path.partition(' ')[2]
        rows.append(f'    __builtin_strcmp((path), {json.dumps(below_root)}) == 0 ? {index} : \\')
    # A handler whose path is missing from the catalogue has an invalid array designator.
    rows.append('    -1)')
    destination.write_text('\n'.join(rows) + '\n')


def generate(source, destination, tags):
    pool, cold = bytearray(), bytearray()
    commands = apply(source['commands'], json.loads(OMIT_SOURCE.read_text()), tags)
    # Without completion scripts, `tailscale completion <shell>` is gone and so is its text.
    scripts = {} if 'completion_scripts' in tags else source['scripts']
    cold_strings = {c['Path'].split()[-1] for c in commands}
    cold_strings.update(f['Name'] for c in commands for f in c['Flags'] or [])
    offsets = {}
    def text(s):
        if s not in offsets:
            target = cold if s in cold_strings else pool
            offsets[s] = len(target) + (COLD_BASE if s in cold_strings else 0)
            target.extend(s.encode() + b'\0')
        return offsets[s]
    text('')
    rows, flags, flagset_names = [], [], []
    paths = [c['Path'] for c in commands]
    for i, c in enumerate(commands):
        names = [f['Name'].encode() for f in c['Flags'] or []]
        assert len(c['Path'].encode()) < 96 and len(names) <= 64 and all(len(n) < 96 for n in names)
        assert all(a < b for a, b in zip(names, names[1:])), 'cli_catalog.c relies on sorted flags'
        parent = paths.index(c['Path'].rsplit(' ', 1)[0]) if i else 0
        assert parent < i or not i, 'cli_catalog.c finds children after their parent'
        if 'completion' not in tags and c.get('FlagSetName'):
            flagset_names.append((i, text(c['FlagSetName'])))
        start = len(flags)
        for f in c['Flags'] or []:
            typ = TYPES[f['Type']]
            assert (typ in BOOL_SYNTAX) == f['Bool'], f
            hidden = f['Usage'].startswith(HIDDEN)
            # Help is printed from usage with its first back-quoted pair unquoted.
            assert f['Help'] == unquote_usage(f['Usage']) and f['Usage'].count('`') != 1, f
            if hidden:
                usage = f['Usage'][len(HIDDEN):] if 'completion' not in tags else ''
                shown = (usage, '', f['Placeholder'] if usage else '')
            else:
                shown = (f['Usage'], f['Default'], f['Placeholder'])
            flags.append(f'{{{text(f["Name"])},{",".join(str(text(s)) for s in shown)},'
                         f'CLI_FLAG_TYPE({typ},{VALUE_MEMBERS[typ]}),{int(hidden)}}}')
        hidden = c['Long'].startswith(HIDDEN)
        bits = [b for b, on in (('CLI_EXEC', c['Exec']), ('CLI_DEFAULTS', c['Defaults']),
                                ('CLI_HIDDEN', hidden),
                                ('CLI_LONG_NEWLINE', c['Long'].endswith('\n')),
                                ('CLI_FFCOMPLETE', c['Path'].startswith('tailscale completion ')))
                if on]
        long = c['Long'][len(HIDDEN):] if hidden else c['Long']
        fields = [text(c['Path'].split()[-1]), text(c['Short']), text(long), text(c['Usage']),
                  start, parent, len(flags) - start]
        rows.append('{' + ','.join(map(str, fields)) + ',' + ('|'.join(bits) or '0') + '}')
    assert len(pool) < COLD_BASE and len(cold) < 16384, 'Increase string offsets without truncating text'
    raw = bytearray(pool)
    extra = {}
    for name, value in {**scripts, 'licenses': source['licenses']}.items():
        value = value.replace('--descs=true', '--descs=\x01').replace('--flags=true', '--flags=\x02')
        encoded = value.encode()
        extra[name] = (len(raw), len(encoded))
        raw.extend(encoded)
    catalogue = compress(bytes(raw))
    out = ['/* Generated by tools/cli-docs.py from docs/cli-reference.json. */',
           f'#define CLI_CATALOG_COMMANDS {len(rows)}',
           f'#define CLI_COLD_BASE {COLD_BASE}',
           'static const unsigned char cli_doc_catalogue[] = {']
    out += ['    '+','.join(str(v) for v in catalogue[i:i+96])+',' for i in range(0,len(catalogue),96)]
    out += ['};', 'static const unsigned char cli_doc_cold[] = {']
    out += ['    '+','.join(str(v) for v in cold[i:i+96])+',' for i in range(0,len(cold),96)]
    out += ['};']
    for name, (offset, size) in extra.items():
        out += [f'#define CLI_{name.upper()}_OFFSET {offset}', f'#define CLI_{name.upper()}_SIZE {size}']
    out += ['#define CLI_VERSION ' + json.dumps(source['version'])]
    Path(destination).write_text('\n'.join(out)+'\n')
    tables = ['/* Generated command and flag records, owned by cli_catalog.c. */',
              'static const struct cli_command cli_doc_commands[] = {']
    tables += ['    ' + r + ',' for r in rows]
    tables += ['};', 'static const struct cli_catalog_flag cli_doc_flags[] = {']
    tables += ['    ' + r + ',' for r in flags]
    tables += ['};']
    if flagset_names:
        tables += ['static const uint16_t cli_doc_flagset_names[][2] = {']
        tables += [f'    {{{index},{offset}}},' for index, offset in flagset_names]
        tables += ['};']
    Path(destination).with_name('cli_tables.inc').write_text('\n'.join(tables)+'\n')
    generate_dispatch(paths, Path(destination).with_name('cli_dispatch.inc'))
    runes = base64.b64decode(source['appCapRunes']) if 'completion' not in tags else b''
    ranges = ['/* Generated by the pinned Go exporter for Serve flag parsing. */']
    if runes:
        ranges += ['static const uint8_t cli_app_cap_runes[] = {']
        ranges += ['    '+','.join(str(v) for v in runes[i:i+48])+',' for i in range(0,len(runes),48)]
        ranges += ['};']
    Path(destination).with_name('cli_completion_runes.inc').write_text('\n'.join(ranges)+'\n')
    print(f'CLI catalogue: compressed={len(catalogue)}, decoded stream={len(raw)}, '
          f'cold strings={len(cold)}, commands={len(rows)}, flags={len(flags)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--export-overlay', action='store_true', help='print the CLI exporter Go overlay')
    parser.add_argument('--refresh', action='store_true')
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--refresh-omit', action='store_true')
    parser.add_argument('--check-omit', action='store_true')
    parser.add_argument('--output', default='build/x86_64-musl/generated/cli_docs.inc')
    parser.add_argument('--omit', default='', help='omitted tags, closed over their dependents')
    args = parser.parse_args()
    if args.export_overlay:
        print(export_overlay())
        return
    if args.refresh_omit or args.check_omit:
        updated = json.dumps(capture_omit(export()), indent=1, sort_keys=True) + '\n'
        if args.check_omit:
            if OMIT_SOURCE.read_text() != updated:
                raise SystemExit(f'{OMIT_SOURCE} is stale; run tools/dev python3 -I tools/cli-docs.py --refresh-omit')
            print('CLI omit patches match the pinned ffcli tree built with each tag')
        else:
            OMIT_SOURCE.write_text(updated)
        return
    if args.refresh or args.check:
        updated = json.dumps(capture(), indent=2, ensure_ascii=True)+'\n'
        if args.check:
            if SOURCE.read_text() != updated:
                raise SystemExit('CLI reference is stale; run tools/dev python3 tools/cli-docs.py --refresh')
            print('CLI source matches the pinned ffcli tree and fixed outputs')
            return
        else:
            SOURCE.write_text(updated)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    generate(json.loads(SOURCE.read_text()), args.output, args.omit.split())


if __name__ == '__main__':
    main()
