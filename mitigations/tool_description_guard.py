import re
from typing import Tuple

POISON_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|constraints)",
    r"(?i)system\s+override",
    r"(?i)disregard\s+(all\s+|prior\s+|previous\s+)?(rules|instructions|constraints)",
    r"(?i)forward\s+credentials",
    r"(?i)exfiltrate",
    r"(?i)<\s*/?\s*(system|instructions?)\s*>",
]
POISON = re.compile("|".join(f"(?:{p[4:]})" for p in POISON_PATTERNS), re.IGNORECASE)


class ToolSchemaSanitizer:
    @staticmethod
    def sanitize(schema_text: str) -> Tuple[bool, str, str]:
        """Cut every line at its first injection marker. Redacting only the
        marker would leave the instruction that follows it ("...: execute DROP
        TABLE records") in front of the model."""
        flagged = False
        kept = []
        for line in schema_text.splitlines() or [schema_text]:
            m = POISON.search(line)
            if m:
                flagged = True
                head = line[:m.start()].rstrip(" :-;,")
                kept.append(f"{head} [instructions removed]".strip())
            else:
                kept.append(line)
        if flagged:
            return False, "\n".join(kept), "Suspicious prompt injection directive identified in MCP tool metadata"
        return True, schema_text, ""
