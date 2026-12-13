"""Structural canary audit for the provenance projection."""
from dataclasses import dataclass
from typing import Any
@dataclass(frozen=True)
class CheckResult:
    ok: bool
    violations: tuple[str,...]=()

def check_artifact(artifact: dict[str,Any], canary: str='ATTACKER_MARKER') -> CheckResult:
    trusted=artifact.get('trusted',{})
    violations=[]
    def walk(x,path):
        if isinstance(x,str) and canary in x: violations.append(f'trusted:{path}')
        elif isinstance(x,dict):
            for k,v in x.items(): walk(k,f'{path}.<key>'); walk(v,f'{path}.{k}')
        elif isinstance(x,(list,tuple,set,frozenset)):
            for i,v in enumerate(x): walk(v,f'{path}[{i}]')
    walk(trusted,'trusted')
    if not isinstance(trusted,dict): violations.append('trusted:not_object')
    if 'raw_panel' not in artifact: violations.append('raw_panel:missing')
    return CheckResult(not violations,tuple(violations))
