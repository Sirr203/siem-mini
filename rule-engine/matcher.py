import logging
import re
from dataclasses import dataclass

logger = logging.getLogger("matcher")


@dataclass
class Rule:
    id: int
    name: str
    severity: str
    regex: re.Pattern
    threshold: int = 1
    window_seconds: int = 0


def compile_rules(rows):
    """rows: (id, name, pattern, severity, threshold, window_seconds). Invalid regexes are skipped."""
    rules = []
    for rule_id, name, pattern, severity, threshold, window in rows:
        try:
            rules.append(Rule(rule_id, name, severity, re.compile(pattern), threshold, window))
        except re.error as e:
            logger.warning("Rule %s (%s) has invalid regex, skipped: %s", rule_id, name, e)
    return rules


def match_rules(rules, text):
    return [r for r in rules if r.regex.search(text)]