"""ImageLoad evidence shared by endpoint telemetry, the agent pipe and offline tests."""
import json
import ntpath
import os

TECHNIQUE = 'T1574.001 DLL'
CANDIDATE = 'Trojan.SilverFox'
DEFAULTS = dict(writable=8, sensitive=18, sensitive_host=30, recent_drop=40,
                recent_tamper=50, distinct_modules=55)
DIRECTORIES = ('\\appdata\\', '\\temp\\', '\\tmp\\', '\\downloads\\', '\\users\\public\\',
               '\\programdata\\', '\\desktop\\', '\\recycle\\')


class ImagePolicy:
    def __init__(self, base):
        self.dlls = frozenset('version.dll winmm.dll dbghelp.dll dxgi.dll d3d9.dll d3d11.dll winhttp.dll wintrust.dll usp10.dll'.split())
        self.hosts = frozenset('rundll32.exe regsvr32.exe mshta.exe installutil.exe control.exe'.split())
        self.scores = DEFAULTS.copy()
        self.warning = ''
        try:
            with open(os.path.join(base, 'SevenAgent', 'agent_rules.json'), encoding='utf-8-sig') as f:
                rule = next(r for r in json.load(f)['rules']
                            if r['id'] == 'Agent.HighConfidence.SideloadChain' and r['kind'] == 'ImageLoad')
            scores = {key: rule.get('image_scores', {}).get(key, value) for key, value in DEFAULTS.items()}
            values = list(scores.values())
            if (not all(type(n) is int and 0 < n <= 60 for n in values)
                    or values != sorted(values) or values[0] > 10 or values[1] > 20):
                raise ValueError('invalid ImageLoad scores')
            names = []
            for key, suffix, fallback in (('dll_names', '.dll', self.dlls), ('sensitive_hosts', '.exe', self.hosts)):
                entries = rule.get(key, list(fallback))
                if not isinstance(entries, list) or not entries or not all(
                        isinstance(n, str) and ntpath.basename(n) == n and n.lower().endswith(suffix)
                        and not set(n).intersection('*?') for n in entries):
                    raise ValueError(key)
                names.append(frozenset(n.lower() for n in entries))
            self.dlls, self.hosts = names
            self.scores = scores
        except (OSError, ValueError, KeyError, StopIteration, TypeError, AttributeError) as exc:
            self.warning = 'ImageLoad defaults in use: ' + repr(exc)

    def tier(self, host, module):
        module = ntpath.normcase(ntpath.normpath(module or ''))
        if (ntpath.isabs(module) and ntpath.basename(host or '').lower() == 'dllhost.exe'
                and ntpath.basename(module) in ('system.management.automation.dll', 'system.management.automation.ni.dll')):
            return 'com_engine'
        if (not ntpath.isabs(module) or not module.endswith(('.dll', '.ocx'))
                or not any(d in module for d in DIRECTORIES)):
            return None
        if ntpath.basename(module) not in self.dlls:
            return 'writable'
        return 'sensitive_host' if ntpath.basename(host or '').lower() in self.hosts else 'sensitive'

    def evidence(self, host, module, distinct=False):
        tier = self.tier(host, module)
        if tier == 'com_engine':
            return 20, 'T1059.001 PowerShell | COM engine module | ' + module
        if not tier:
            return 0, 'ImageLoad ' + module
        if distinct and tier == 'sensitive_host':
            tier = 'distinct_modules'
        label = '' if tier == 'writable' else TECHNIQUE + ' | '
        if tier == 'distinct_modules':
            label += CANDIDATE + ' candidate | '
        return self.scores[tier], label + tier + ' | ' + module

    def account(self, rec, origin, proposed, detail, now):
        """Called under the ledger lock. Credit only an increase in evidence for the chain."""
        if detail.startswith(TECHNIQUE + ' | ') and proposed < self.scores['distinct_modules']:
            module = ntpath.normcase(detail.rsplit(' | ', 1)[-1])
            for event in reversed(rec.get('events', ())):
                if len(event) < 5 or event[4] != origin or not 0 <= now-event[0] <= 30 or event[3] <= 0:
                    continue
                if event[1] in ('av_tamper', 'defense_tamper'):
                    proposed = max(proposed, self.scores['recent_tamper'])
                    detail = CANDIDATE + ' candidate | recent_tamper | ' + detail
                    break
                if event[1] == 'dll_drop':
                    path = event[2].split(' | ', 1)[0].partition(' ')[2]
                    if path and ntpath.normcase(ntpath.normpath(path)) == ntpath.normpath(module):
                        proposed = max(proposed, self.scores['recent_drop'])
                        if 'recent_drop | ' not in detail:
                            detail = 'recent_drop | ' + detail
        previous = rec.get('image_credit', 0)
        rec['image_credit'] = max(previous, proposed)
        return max(0, proposed - previous), detail
