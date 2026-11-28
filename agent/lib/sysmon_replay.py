#!/usr/bin/env python3
"""
Replays exported Sysmon events through a Sysmon config, to measure a filter
change before it reaches an endpoint. Sysmon itself has no dry run.

    sysmon_replay.py <events.json> <config.xml> [more configs...]

events.json: {"sysmon": [{"e": <event id>, "t": <iso time>, "<Field>": "<value>"}, ...]}

The events are what an earlier config let through, so this shows what a new
config removes, never what it would newly add.
"""
import collections
import json
import sys
import xml.etree.ElementTree as ET

TAGS = {1: 'ProcessCreate', 2: 'FileCreateTime', 3: 'NetworkConnect', 5: 'ProcessTerminate', 6: 'DriverLoad',
        7: 'ImageLoad', 8: 'CreateRemoteThread', 9: 'RawAccessRead', 10: 'ProcessAccess', 11: 'FileCreate',
        12: 'RegistryEvent', 13: 'RegistryEvent', 14: 'RegistryEvent', 15: 'FileCreateStreamHash',
        17: 'PipeEvent', 18: 'PipeEvent', 22: 'DnsQuery'}


def match_cond(cond, want, got):
    w, g = (want or '').lower(), (got or '').lower()
    parts = [x for x in w.split(';') if x]
    return {
        'is': lambda: g == w, 'is not': lambda: g != w,
        'contains': lambda: w in g, 'excludes': lambda: w not in g,
        'begin with': lambda: g.startswith(w), 'not begin with': lambda: not g.startswith(w),
        'end with': lambda: g.endswith(w), 'not end with': lambda: not g.endswith(w),
        'image': lambda: g == w or g.rsplit('\\', 1)[-1] == w,
        'contains any': lambda: any(p in g for p in parts), 'contains all': lambda: all(p in g for p in parts),
        'excludes any': lambda: any(p not in g for p in parts), 'excludes all': lambda: not any(p in g for p in parts),
        'is any': lambda: g in parts,
    }[cond or 'is']()


def match(el, ev):
    if el.tag == 'Rule':
        results = (match(c, ev) for c in el)
        return any(results) if el.get('groupRelation') == 'or' else all(results)
    return match_cond(el.get('condition'), el.text, ev.get(el.tag))


def load(path):
    rules = collections.defaultdict(lambda: {'include': [], 'exclude': []})
    seen = collections.defaultdict(set)
    for group in ET.parse(path).getroot().find('EventFiltering'):
        for ev in group:
            seen[ev.tag].add(ev.get('onmatch'))
            rules[ev.tag][ev.get('onmatch')].extend(list(ev))
    return rules, seen


def keeps(rules, seen, ev):
    tag = TAGS.get(ev['e'])
    if tag is None or tag not in seen:
        return True
    r = rules[tag]
    if any(match(el, ev) for el in r['exclude']):
        return False
    return any(match(el, ev) for el in r['include']) if 'include' in seen[tag] else True


def main(events, *configs):
    data = json.load(open(events))['sysmon']
    from datetime import datetime
    ts = [datetime.fromisoformat(e['t'][:26]) for e in data]
    hours = (max(ts) - min(ts)).total_seconds() / 3600
    print(f'{len(data)} events over {hours:.1f} h\n')
    for path in configs:
        rules, seen = load(path)
        kept = [e for e in data if keeps(rules, seen, e)]
        print(f'== {path}\n   {len(kept)}/{len(data)} kept, {len(kept) / hours * 24:.0f}/day (was {len(data) / hours * 24:.0f}/day)')
        before, after = collections.Counter(e['e'] for e in data), collections.Counter(e['e'] for e in kept)
        for eid, n in before.most_common():
            print(f'   EID {eid:<3} {n:6} -> {after[eid]:6}')
        print('   top survivors:')
        top = collections.Counter((e['e'], (e.get('Image') or e.get('SourceImage') or '')[-52:],
                                   (e.get('TargetFilename') or e.get('ImageLoaded') or e.get('DestinationPort') or e.get('PipeName') or e.get('TargetObject') or e.get('CommandLine') or '')[:48])
                                  for e in kept)
        for k, v in top.most_common(22):
            print(f'     {v:5} {k}')
        print()


if __name__ == '__main__':
    main(*sys.argv[1:])
