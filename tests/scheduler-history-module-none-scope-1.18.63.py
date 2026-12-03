#!/usr/bin/env python3
"""1.18.63: a scoped person no longer sees run history for module-owned or no-target schedules."""
import ast
import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else '.').resolve()
path = root / 'framwork/tec_tac/scheduler_views.py'
source = path.read_text(encoding='utf-8')
tree = ast.parse(source)
cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'SchedulerRunListView')


def method(name):
    fn = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == name)
    module = ast.Module(body=[fn], type_ignores=[])
    ast.fix_missing_locations(module)
    return module


class Meta:
    db_table = 'tec_tac_schedulerun'


class Run:
    _meta = Meta


class Conn:
    vendor = 'postgresql'


class QS:
    def __init__(self):
        self.where = None
        self.params = None

    def extra(self, where, params):
        self.where, self.params = where, params
        return self


def ref(targets):
    return targets['ref']


ns = {'tactical_scope_ref': ref, 'SchedulerTargetShapeError': ValueError, 'TecTacScheduleRun': Run, 'connection': Conn}
exec(compile(method('_scope_snapshot_allows'), str(path), 'exec'), ns)
exec(compile(method('_sql_scope_prefilter'), str(path), 'exec'), ns)
allows = ns['_scope_snapshot_allows'].__func__
prefilter = ns['_sql_scope_prefilter'].__func__

scope = {'unrestricted': False, 'client_ids': frozenset({1, 2}), 'site_ids': frozenset({10}), 'endpoint_ids': frozenset({'21'})}
unrestricted = {'unrestricted': True}


def kind(k, values=()):
    return {'ref': {'kind': k, 'values': list(values)}}


for k in ('none', 'module', 'dynamic_unscoped', 'custom_type', ''):
    assert not allows(kind(k), scope), k
assert not allows(kind('module', [1]), scope)
assert allows(kind('client', [1, 2]), scope)
assert allows(kind('site', [10]), scope)
assert allows(kind('endpoint', ['21']), scope)
assert not allows(kind('client', [3]), scope)
for k in ('none', 'module'):
    assert allows(kind(k), unrestricted), k

qs = prefilter(QS(), scope)
sql = qs.where[0]
assert "'none'" not in sql, sql
for needle in ("IN ('client','clients')", "IN ('site','sites')", "IN ('endpoint','endpoints','agent','agents')", "= 'dynamic'"):
    assert needle in sql, needle
assert sql.count('%s') == len(qs.params) == 6
assert sql.strip().startswith('(') and sql.strip().endswith(')')
assert sql.count('(') == sql.count(')'), 'balanced brackets'

plain = QS()
assert prefilter(plain, unrestricted) is plain and plain.where is None
ns['connection'] = type('C', (), {'vendor': 'sqlite'})
plain = QS()
assert prefilter(plain, scope) is plain and plain.where is None

assert 'if kind in {"none", "module"}:\n            return True' not in source.replace('\r\n', '\n'), 'the leaking line is back'
assert 'if kind in {"none", "module"}:\n            return False' in source.replace('\r\n', '\n')
raw = path.read_bytes()
assert raw.count(b'\r\n') == raw.count(b'\n'), 'scheduler_views.py keeps CRLF'
print('scheduler history module/none scope 1.18.63: PASS')
