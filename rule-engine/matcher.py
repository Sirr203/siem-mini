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


def compile_rules(rows):
    """rows: danh sách (id, name, pattern, severity). Rule nào regex sai thì bỏ qua."""
    rules = []
    for rule_id, name, pattern, severity in rows:
        try:
            rules.append(Rule(rule_id, name, severity, re.compile(pattern)))
        except re.error as e:
            logger.warning("Rule %s (%s) has invalid regex, skipped: %s", rule_id, name, e)
    return rules


def match_rules(rules, text):
    """Trả về danh sách rule khớp với đoạn text."""
    return [r for r in rules if r.regex.search(text)]