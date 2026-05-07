"""Sysmon XML configuration generator with groupRelation support."""

import xml.dom.minidom
from xml.etree.ElementTree import Element, SubElement, tostring

from .events import SYSMON_EVENTS
from .models import GenerateRequest, EventConfig


def build_xml(req: GenerateRequest) -> str:
    """Generate a valid Sysmon XML configuration from the request payload."""

    root = Element("Sysmon", attrib={"schemaversion": "4.90"})

    gc = req.global_config

    # Hash algorithms
    if gc.hash_algorithms:
        hash_el = SubElement(root, "HashAlgorithms")
        hash_el.text = ",".join(gc.hash_algorithms)

    # Check revocation
    if gc.check_revocation:
        SubElement(root, "CheckRevocation")

    # DNS Lookup
    if gc.dns_lookup:
        SubElement(root, "DnsLookup")

    # Archive directory
    if gc.archive_directory:
        arch_el = SubElement(root, "ArchiveDirectory")
        arch_el.text = gc.archive_directory

    # Event filtering
    ef = SubElement(root, "EventFiltering")

    for event in SYSMON_EVENTS:
        eid = str(event["id"])
        ecfg = req.events.get(eid, EventConfig())

        if not event["configurable"]:
            continue

        if not ecfg.enabled:
            # Disabled → onmatch include with no rules = log nothing
            SubElement(ef, event["tag"], attrib={"onmatch": "include"})
            continue

        if not ecfg.rules:
            # No rules — just set onmatch
            SubElement(ef, event["tag"], attrib={"onmatch": ecfg.onmatch})
        else:
            # Rules present — wrap in RuleGroup with groupRelation
            group_rel = ecfg.groupRelation if ecfg.groupRelation in ("or", "and") else "or"
            rg = SubElement(ef, "RuleGroup", attrib={
                "name": "",
                "groupRelation": group_rel
            })
            tag_el = SubElement(rg, event["tag"], attrib={"onmatch": ecfg.onmatch})
            for rule in ecfg.rules:
                r_el = SubElement(tag_el, rule.field, attrib={"condition": rule.condition})
                r_el.text = rule.value

    # Pretty-print XML
    raw = tostring(root, encoding="unicode", xml_declaration=False)
    pretty = xml.dom.minidom.parseString(raw).toprettyxml(indent="  ", encoding=None)

    # Clean up minidom artifacts
    lines = [line for line in pretty.split("\n") if line.strip()]
    lines = [line for line in lines if not line.startswith("<?xml")]

    return '<?xml version="1.0" encoding="UTF-8"?>\n' + "\n".join(lines)
