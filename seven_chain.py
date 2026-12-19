"""Process-instance relationships and report state. Path hints never affect enforcement."""
import os
from collections import OrderedDict
import threading
import time

from seven_event_scan import local_path


def parent_of(tree, pid):
    node = tree.get(pid) or {}
    ppid = node.get('ppid') or 0
    parent = tree.get(ppid)
    if not parent or ppid <= 4 or ppid == pid:
        return 0
    seen = node.get('first_seen', 0)
    start = parent.get('first_seen', 0)
    if node.get('parent_seen', start) != start:
        return 0
    if seen and (start > seen + 1 or (parent.get('exit_time') or float('inf')) < seen - 1):
        return 0
    return ppid


def root_of(tree, pid):
    seen = set()
    while pid and pid not in seen:
        seen.add(pid)
        parent = parent_of(tree, pid)
        if not parent:
            return pid
        pid = parent
    # Break cycles at a consistent member, independent of the starting descendant.
    cycle = set()
    while pid and pid not in cycle:
        cycle.add(pid)
        pid = parent_of(tree,pid)
    return min(cycle, default=0)


def resolve_owner(tree, path, owners=()):
    """Resolve ambiguous scan ownership only if all candidates share a root."""
    target = local_path(path)
    candidates = {p for p in owners if p > 4}
    if not candidates and target:
        now = time.time()
        candidates = {p for p,n in tree.items() if isinstance(p,int) and p > 4 and
                      local_path(n.get('path')) == target and
                      now - (n.get('last_seen') or n.get('first_seen') or 0) <= 30}
    roots = {root_of(tree,p) for p in candidates}
    return roots.pop() if len(roots)==1 else 0


class ReportBook:
    """Serialize publication only. Detection and scoring never acquire the writer lock."""
    def __init__(self):
        self.writer = threading.Lock()
        self.entries = []
        self.active = {}
        self.pending = set()
        self.dirty = set()
        self.lock = threading.Lock()
        self.jobs = OrderedDict()
        self.worker = None
        self.ready = threading.Condition()

    def submit(self, key, events, render):
        """Keep HTML and disk I/O off the alert readers. Merge only identical instances."""
        with self.ready:
            while key not in self.jobs and len(self.jobs)>=512:
                self.ready.wait()
            if key in self.jobs:
                self.jobs[key][0].extend(events)
            else:
                self.jobs[key] = (list(events),render)
            if not self.worker or not self.worker.is_alive():
                self.worker = threading.Thread(target=self._drain,daemon=True,name='ChainReports')
                self.worker.start()
            self.ready.notify_all()

    def _drain(self):
        while True:
            with self.ready:
                if not self.ready.wait_for(lambda: bool(self.jobs),timeout=15):
                    self.worker = None
                    return
                _,(events,render) = self.jobs.popitem(last=False)
                self.ready.notify_all()
            try:
                render(events)
            except Exception:
                import logging
                logging.exception('Chain report could not be published')

    def refresh(self, pid, callback):
        group = self.active.get(pid)
        if not group:
            return
        with self.lock:
            if group in self.pending:
                self.dirty.add(group)
                return
            self.pending.add(group)
        def run():
            with self.lock:
                self.dirty.discard(group)
            try:
                callback(pid)
            finally:
                with self.lock:
                    self.pending.discard(group)
                    again = group in self.dirty
                    self.dirty.discard(group)
                if again:
                    self.refresh(pid,callback)
        timer = threading.Timer(.35, run)
        timer.daemon = True
        try:
            timer.start()
        except RuntimeError:
            with self.lock:
                self.pending.discard(group)

    def prepare(self, tree, members, root, path, action, rows, score, folder):
        now = time.monotonic()
        key = local_path(path)
        instances = {p:tree.get(p,{}).get('first_seen',0) for p in members if p}
        paths = {local_path(tree.get(p,{}).get('path')) for p in members} | {key}
        paths.discard('')
        self.entries = [e for e in self.entries if now-e['time'] < 600 and
                        os.path.dirname(e['file']) == folder and os.path.isfile(e['file'])]
        linked = []
        for e in self.entries:
            same = any((p,ts) in e['ids'].items() for p,ts in instances.items() if ts)
            if not same and now-e['time'] < 15 and paths & e['paths']:
                # No topology yet, or a report produced before process registration.
                if not e['ids']:
                    same = not root or resolve_owner(tree,e['path']) == root
                elif not root:
                    same = False
                else:
                    same = any(p in instances and not ts for p,ts in e['ids'].items())
            if same:
                linked.append(e)
        if linked:
            filename = linked[0]['file']
        else:
            stamp = time.strftime('%Y%m%d_%H%M%S')
            filename = os.path.join(folder, f'chain_{root}_{stamp}_{time.time_ns()}.html')
        rank = {'reported':0,'detected':1,'blocked':2,'terminated':3,'quarantined':4,'rolled back':5}
        merged = {}
        def collect(row):
            r = dict(row)
            if not r['org'] and root:
                r['org'] = root
            if r['org'] not in members:
                return
            identity = (r['org'],r['src'],r['et'],r['det'],0 if r['src']=='extra' else r['ts'])
            merged[identity] = r
        for e in linked:
            if rank.get(e['action'],1) > rank.get(action,1):
                action = e['action']
            score = max(score,e['score'])
            for r in e['rows']:
                collect(r)
        for r in rows:
            collect(r)
        history = sorted(merged.values(),key=lambda r:r['ts'] or 0)[-4000:]
        # A response can clear the live ledger. Keep subsequent findings in the displayed total.
        score = max(score,sum(r['pt'] for r in history if r['src']=='ledger'))
        entry = dict(file=filename,time=now,ids=instances,paths=paths,path=path,
                     rows=history,score=score,action=action)
        return entry,linked

    def publish(self, entry, linked, content):
        path = entry['file']
        tmp = path + '.tmp'
        try:
            with open(tmp,'w',encoding='utf8') as f:
                f.write(content)
            os.replace(tmp,path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        for old in linked:
            self.entries.remove(old)
            if old['file'] != path:
                try:
                    os.remove(old['file'])
                except OSError:
                    pass
        self.entries = self.entries[-99:] + [entry]
        self.active = {p:e['file'] for e in self.entries for p in e['ids']}
        return path


def adopt_ledger(scores, child, root, node, parent):
    """Move provisional events once, applying the normal chain caps to existing credit."""
    early = scores.get(child)
    if (not early or child == root or
            not early.get('events') or early['events'][0][0] < node['first_seen'] - 1):
        return
    dest = scores.setdefault(root, dict(name=parent.get('name'),path=parent.get('path'),
                                        score=0,events=[],alive=True,enforced=False))
    seen = dest.setdefault('point_dedup',{})
    journal = dest['events']
    previous = dest['score']
    image_limit = max(0,early.get('image_credit',0)-dest.get('image_credit',0))
    for ts,kind,detail,points,origin in early['events']:
        if points > 0 and kind=='imageload':
            points = min(points,image_limit)
            image_limit -= points
        elif points > 0 and kind!='driver_behavior':
            key = (kind,'' if kind=='copy_chain' else detail[:150])
            if abs(ts-seen.get(key,0))<120 or sum(e[1]==kind and e[3]>0 for e in journal)>=4:
                points = 0
            else:
                seen[key] = ts
        journal.append((ts,kind,detail,points,origin))
        dest['score'] += max(0,points)
    dest['events'] = sorted(journal,key=lambda e:e[0])[-400:]
    dest['image_credit'] = max(dest.get('image_credit',0),early.get('image_credit',0))
    # Moving already-responded evidence must not trigger another response.
    for flag in ('has_driver_behavior','has_silvox_behavior','enforced'):
        if early.get(flag):
            dest[flag] = True
    del scores[child]
    return dest["score"] > previous
