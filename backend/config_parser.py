"""Sysmon XML configuration parser — imports existing configs."""

import xml.etree.ElementTree as ET
from .events import SYSMON_EVENTS, CONDITIONS


# Build reverse lookup: tag → event definitions
_TAG_TO_EVENTS = {}
for ev in SYSMON_EVENTS:
    tag = ev["tag"]
    if tag not in _TAG_TO_EVENTS:
        _TAG_TO_EVENTS[tag] = []
    _TAG_TO_EVENTS[tag].append(ev)


def parse_sysmon_xml(xml_content: str) -> dict:
    """Parse a Sysmon XML config and return structured state."""
    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as e:
        return {"success": False, "message": f"XML parse hatası: {str(e)}"}

    result = {
        "success": True,
        "global_config": {
            "hash_algorithms": ["MD5", "SHA256", "IMPHASH"],
            "archive_directory": "Sysmon",
            "check_revocation": False,
            "dns_lookup": False,
        },
        "events": {},
        "stats": {"total_rules": 0, "configured_events": 0}
    }

    # Parse global settings
    hash_el = root.find("HashAlgorithms")
    if hash_el is not None and hash_el.text:
        result["global_config"]["hash_algorithms"] = [
            h.strip() for h in hash_el.text.split(",") if h.strip()
        ]

    if root.find("CheckRevocation") is not None:
        result["global_config"]["check_revocation"] = True

    if root.find("DnsLookup") is not None:
        result["global_config"]["dns_lookup"] = True

    arch_el = root.find("ArchiveDirectory")
    if arch_el is not None and arch_el.text:
        result["global_config"]["archive_directory"] = arch_el.text.strip()

    # Parse EventFiltering
    ef = root.find("EventFiltering")
    if ef is None:
        return result

    # Track which event IDs we've seen
    seen_tags = {}

    for child in ef:
        tag_name = child.tag

        if tag_name == "RuleGroup":
            # RuleGroup contains event tags
            group_relation = child.get("groupRelation", "or")
            for event_tag_el in child:
                _parse_event_tag(event_tag_el, result, group_relation, seen_tags)
        else:
            # Direct event tag (no RuleGroup wrapper)
            _parse_event_tag(child, result, "or", seen_tags)

    result["stats"]["configured_events"] = len(result["events"])
    return result


def _parse_event_tag(el, result: dict, group_relation: str, seen_tags: dict):
    """Parse a single event tag element and add to result."""
    tag_name = el.tag
    onmatch = el.get("onmatch", "exclude")

    # Find matching event ID(s) for this tag
    matching_events = _TAG_TO_EVENTS.get(tag_name, [])
    if not matching_events:
        return

    # Parse rules
    rules = []
    for rule_el in el:
        # Skip nested RuleGroups or non-data elements
        if rule_el.tag in ("RuleGroup",):
            continue
        field = rule_el.tag
        condition = rule_el.get("condition", "is")
        value = rule_el.text or ""
        rules.append({"field": field, "condition": condition, "value": value})

    result["stats"]["total_rules"] += len(rules)

    # For tags that map to multiple events (e.g., RegistryEvent → 12, 13, 14)
    # use a counter to assign to different event IDs
    count = seen_tags.get(tag_name, 0)
    seen_tags[tag_name] = count + 1

    if count < len(matching_events):
        ev = matching_events[count]
    else:
        ev = matching_events[0]

    eid = str(ev["id"])

    # Determine enabled state: if onmatch=include and no rules → disabled
    enabled = True
    if onmatch == "include" and len(rules) == 0:
        enabled = False

    result["events"][eid] = {
        "enabled": enabled,
        "onmatch": onmatch,
        "groupRelation": group_relation,
        "rules": rules
    }
