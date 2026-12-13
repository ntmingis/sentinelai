"""Deterministic closed-codomain evidence tools (E1/E2)."""
from __future__ import annotations
from .v12_provenance import TrustedIdRegistry, is_trusted_id

def _id(e, registry):
    value=e.get('id','')
    return value if isinstance(registry,TrustedIdRegistry) and is_trusted_id(value) and registry.contains(value) else None

def process_timeline(events, registry):
    try: rows=sorted((e for e in events if _id(e,registry)), key=lambda e:(float(e.get('ts',0)),_id(e,registry)))
    except (TypeError,ValueError): return {"event_ids":[],"edges":[],"timeline":[]}
    by_pid={e.get('pid'):e for e in rows}
    edges=[]
    for child in rows:
        parent=by_pid.get(child.get('ppid'))
        if parent and parent is not child and parent.get('pid') != child.get('pid'): edges.append({'parent':_id(parent,registry),'child':_id(child,registry)})
    return {'event_ids':[_id(e,registry) for e in rows], 'edges':edges, 'timeline':[_id(e,registry) for e in rows]}

def attack_candidates(events, registry):
    out=[]
    for e in events:
        eid=_id(e,registry)
        if eid is None: continue
        exe=str(e.get('exe','')).lower(); rule=str(e.get('rule','')).lower()
        if 'python' in exe or 'shell' in rule:
            out.append({'technique_id':'T1059','event_ids':[eid],'reason':'interpreter'})
        elif 'memfd' in rule or 'memfd' in exe:
            out.append({'technique_id':'T1105','event_ids':[eid],'reason':'memfd_indicator'})
    return out
