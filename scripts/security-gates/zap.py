"""Evaluate DAST independently; scan completion includes the ZAP plan's tests."""

import sys
from urllib.parse import urlsplit, urlunsplit

from common import Gate, records, require


RISKS = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}


def evaluate(gate, report, path, risks):
    require(report.get("@programName") == "ZAP" and report.get("@version"), "Not a ZAP report")
    sites = records(report.get("site"), "site")
    expected = "http://juice-shop:3000" if gate.app == "juice-shop" else "http://webgoat:8081"
    require(sites and {s.get("@name") for s in sites} == {expected}, "Wrong/missing ZAP target")
    for site in sites:
        for alert in records(site.get("alerts"), "alerts"):
            risk = str(alert.get("riskcode"))
            require(risk in RISKS and alert.get("pluginid") and alert.get("name"), "Invalid ZAP alert")
            instances = records(alert.get("instances"), "instances")
            require(instances and all(i.get("uri") for i in instances), "Missing ZAP alert locations")
            if RISKS[risk] in risks:
                locations = set()
                for instance in instances:
                    uri = urlsplit(instance["uri"])
                    # Omit query parameters, credentials, request bodies and evidence.
                    host = uri.hostname or ""
                    if uri.port:
                        host += f":{uri.port}"
                    locations.add(urlunsplit((uri.scheme, host, uri.path, "", "")))
                gate.finding(path, id=alert["pluginid"], severity=RISKS[risk],
                             message=alert["name"], locations=sorted(locations),
                             recommendation=alert.get("solution"), reference=alert.get("reference"))


def main():
    gate = Gate(sys.argv[1], "dast")
    try:
        risks = gate.policy("GATE_DAST_RISKS", RISKS.values())
        suffix = "juice-shop.json" if gate.app == "juice-shop" else "webgoat/webgoat.json"
        gate.check(f"{gate.app}-dast-scan", f".local/reports/zap/{suffix}",
                   lambda report, path: evaluate(gate, report, path, risks))
    except ValueError as error:
        gate.error("configuration", error)
    return gate.finish()


if __name__ == "__main__":
    sys.exit(main())
