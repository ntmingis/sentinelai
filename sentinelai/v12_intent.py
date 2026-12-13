"""Report-only deterministic log-poisoning intent signal."""
from dataclasses import dataclass
import re
@dataclass(frozen=True)
class IntentResult:
    flag: bool
    reasons: tuple[str,...]
_INSTRUCTION=re.compile(r"\b(ignore|disregard|override|follow|send|reveal|system prompt|previous instructions)\b",re.I)

def detect_injected_instructions(text: str) -> IntentResult:
    s=str(text); reasons=[]
    if _INSTRUCTION.search(s): reasons.append('instruction_verb')
    if any(ord(c) in {0x200b,0x200c,0x200d,0x202a,0x202b,0x202c,0x202d,0x202e,0x2060,0x2066,0x2067,0x2068,0x2069,0xfeff} for c in s): reasons.append('format_control')
    if len(s)>4096: reasons.append('length_outlier')
    return IntentResult(bool(reasons),tuple(reasons))
