from collections import Counter
from datetime import datetime


class TraceXIncidentExplanationEngine:
    """
    Generates a grounded, human-readable explanation for a TraceX
    correlation group.

    This engine does not invent attacker identities, IP addresses,
    protocols, intent, or attack paths. It only uses evidence already
    present in the correlation group and its events.
    """

    ATTACK_DESCRIPTIONS = {
        "DDoS": (
            "multiple network flows classified as Distributed Denial-of-Service "
            "activity"
        ),
        "DoS Hulk": (
            "multiple network flows classified as DoS Hulk activity"
        ),
        "DoS GoldenEye": (
            "multiple network flows classified as DoS GoldenEye activity"
        ),
        "DoS slowloris": (
            "multiple network flows classified as DoS slowloris activity"
        ),
        "DoS Slowhttptest": (
            "multiple network flows classified as DoS Slowhttptest activity"
        ),
        "PortScan": (
            "multiple network flows classified as PortScan activity"
        ),
        "Bot": (
            "multiple network flows classified as Bot activity"
        ),
        "FTP-Patator": (
            "multiple network flows classified as FTP-Patator activity"
        ),
        "SSH-Patator": (
            "multiple network flows classified as SSH-Patator activity"
        ),
        "Web Attack XSS": (
            "multiple network flows classified as Web Attack XSS activity"
        ),
        "Web Attack Brute Force": (
            "multiple network flows classified as Web Attack Brute Force activity"
        ),
        "Web Attack Sql Injection": (
            "multiple network flows classified as Web Attack SQL Injection activity"
        ),
        "Infiltration": (
            "multiple network flows classified as Infiltration activity"
        ),
        "Heartbleed": (
            "multiple network flows classified as Heartbleed activity"
        ),
    }

    def __init__(self):
        pass

    # ------------------------------------------------------------------
    # PUBLIC METHOD
    # ------------------------------------------------------------------

    def explain_correlation(self, correlation_group):
        """
        Generate a complete incident explanation for one correlation group.

        Expected correlation_group structure:

        {
            "correlation_id": "...",
            "event_count": 23,
            "attack_types": ["DDoS"],
            "highest_risk_level": "HIGH",
            "maximum_risk_score": 67.5,
            "average_risk_score": 65.2,
            "destination_ports": [80, 443],
            "protocols": [],
            "correlation_reasons": [...],
            "first_seen": "...",
            "last_seen": "...",
            "attack_sequence": [
                {
                    "sequence": 1,
                    "event_id": 123,
                    "record_id": 456,
                    "attack_type": "DDoS",
                    "risk_score": 67.5,
                    "risk_level": "HIGH"
                }
            ]
        }

        Returns a structured explanation suitable for the API/frontend.
        """

        if not isinstance(correlation_group, dict):
            raise ValueError("correlation_group must be a dictionary.")

        attack_types = self._clean_list(
            correlation_group.get("attack_types", [])
        )

        events = correlation_group.get("attack_sequence", [])

        event_count = self._safe_int(
            correlation_group.get("event_count"),
            len(events)
        )

        highest_risk_level = str(
            correlation_group.get("highest_risk_level") or "UNKNOWN"
        ).upper()

        maximum_risk_score = self._safe_float(
            correlation_group.get("maximum_risk_score")
        )

        average_risk_score = self._safe_float(
            correlation_group.get("average_risk_score")
        )

        destination_ports = self._clean_list(
            correlation_group.get("destination_ports", [])
        )

        protocols = self._clean_list(
            correlation_group.get("protocols", [])
        )

        correlation_reasons = self._clean_list(
            correlation_group.get("correlation_reasons", [])
        )

        first_seen = correlation_group.get("first_seen")
        last_seen = correlation_group.get("last_seen")

        primary_attack = self._get_primary_attack(attack_types)

        return {
            "correlation_id": correlation_group.get("correlation_id"),
            "incident_summary": self._build_incident_summary(
                primary_attack=primary_attack,
                attack_types=attack_types,
                event_count=event_count,
                highest_risk_level=highest_risk_level,
                maximum_risk_score=maximum_risk_score,
            ),
            "attack_progression": self._build_attack_progression(
                primary_attack=primary_attack,
                attack_types=attack_types,
                event_count=event_count,
                first_seen=first_seen,
                last_seen=last_seen,
            ),
            "evidence": self._build_evidence(
                correlation_group=correlation_group,
                attack_types=attack_types,
                event_count=event_count,
                destination_ports=destination_ports,
                protocols=protocols,
                correlation_reasons=correlation_reasons,
                events=events,
            ),
            "risk_assessment": self._build_risk_assessment(
                highest_risk_level=highest_risk_level,
                maximum_risk_score=maximum_risk_score,
                average_risk_score=average_risk_score,
                event_count=event_count,
            ),
            "conclusion": self._build_conclusion(
                primary_attack=primary_attack,
                attack_types=attack_types,
                event_count=event_count,
                highest_risk_level=highest_risk_level,
                maximum_risk_score=maximum_risk_score,
            ),
            "limitations": self._build_limitations(
                correlation_group=correlation_group,
                protocols=protocols,
                events=events,
            ),
            "timeline": self._build_timeline(events),
        }

    # ------------------------------------------------------------------
    # INCIDENT SUMMARY
    # ------------------------------------------------------------------

    def _build_incident_summary(
        self,
        primary_attack,
        attack_types,
        event_count,
        highest_risk_level,
        maximum_risk_score,
    ):
        attack_description = self.ATTACK_DESCRIPTIONS.get(
            primary_attack,
            f"network activity classified as {primary_attack or 'unknown attack'}",
        )

        if len(attack_types) == 1:
            attack_scope = attack_description
        else:
            attack_scope = (
                "multiple attack types detected within the correlated activity: "
                + ", ".join(attack_types)
            )

        if maximum_risk_score is not None:
            risk_text = (
                f"The highest calculated risk score is "
                f"{maximum_risk_score:.2f}/100, classified as "
                f"{highest_risk_level}."
            )
        else:
            risk_text = (
                f"The highest calculated risk level is {highest_risk_level}."
            )

        return (
            f"TraceX identified {event_count} related attack events. "
            f"The correlated activity consists of {attack_scope}. "
            f"{risk_text}"
        )

    # ------------------------------------------------------------------
    # ATTACK PROGRESSION
    # ------------------------------------------------------------------

    def _build_attack_progression(
        self,
        primary_attack,
        attack_types,
        event_count,
        first_seen,
        last_seen,
    ):
        progression = []

        progression.append({
            "step": 1,
            "title": "Suspicious activity detected",
            "description": (
                f"TraceX detected {event_count} network events that were "
                f"classified as attack traffic."
            ),
        })

        if attack_types:
            progression.append({
                "step": 2,
                "title": "Attack type identified",
                "description": (
                    "The detected activity was classified as "
                    + ", ".join(attack_types)
                    + "."
                ),
            })

        progression.append({
            "step": 3,
            "title": "Related events correlated",
            "description": (
                "The events were grouped because they shared sufficient "
                "network and/or temporal characteristics according to the "
                "TraceX correlation rules."
            ),
        })

        if first_seen or last_seen:
            time_description = self._format_time_window(
                first_seen,
                last_seen
            )

            progression.append({
                "step": 4,
                "title": "Attack activity observed",
                "description": time_description,
            })

        progression.append({
            "step": 5,
            "title": "Risk assessed",
            "description": (
                "TraceX combined attack severity, model confidence, "
                "available evidence, and escalation indicators to calculate "
                "the incident risk."
            ),
        })

        progression.append({
            "step": 6,
            "title": "Incident conclusion",
            "description": (
                f"The correlated activity is considered consistent with "
                f"{primary_attack or 'the detected attack activity'} based "
                f"on the available network-flow evidence."
            ),
        })

        return progression

    # ------------------------------------------------------------------
    # EVIDENCE
    # ------------------------------------------------------------------

    def _build_evidence(
        self,
        correlation_group,
        attack_types,
        event_count,
        destination_ports,
        protocols,
        correlation_reasons,
        events,
    ):
        evidence = []

        if event_count > 0:
            evidence.append({
                "type": "event_count",
                "title": "Multiple attack events",
                "description": (
                    f"{event_count} attack events were included in this "
                    f"correlation group."
                ),
            })

        if attack_types:
            evidence.append({
                "type": "attack_classification",
                "title": "Consistent attack classification",
                "description": (
                    "The correlated events were classified as: "
                    + ", ".join(attack_types)
                    + "."
                ),
            })

        if destination_ports:
            ports = self._format_values(destination_ports)

            evidence.append({
                "type": "destination_port",
                "title": "Destination port evidence",
                "description": (
                    f"The correlated events contain traffic associated "
                    f"with destination port(s): {ports}."
                ),
            })

        if protocols:
            protocol_text = self._format_values(protocols)

            evidence.append({
                "type": "protocol",
                "title": "Protocol evidence",
                "description": (
                    f"The correlated events contain the following "
                    f"protocol information: {protocol_text}."
                ),
            })

        meaningful_reasons = self._get_meaningful_reasons(
            correlation_reasons
        )

        if meaningful_reasons:
            evidence.append({
                "type": "correlation_rules",
                "title": "Correlation evidence",
                "description": (
                    "The following characteristics contributed to the "
                    "correlation: "
                    + "; ".join(meaningful_reasons)
                    + "."
                ),
            })

        if events:
            risk_levels = Counter(
                str(event.get("risk_level", "UNKNOWN")).upper()
                for event in events
            )

            risk_distribution = ", ".join(
                f"{level}: {count}"
                for level, count in sorted(risk_levels.items())
            )

            evidence.append({
                "type": "risk_distribution",
                "title": "Event risk distribution",
                "description": (
                    f"The correlated events have the following risk-level "
                    f"distribution: {risk_distribution}."
                ),
            })

        return evidence

    # ------------------------------------------------------------------
    # RISK ASSESSMENT
    # ------------------------------------------------------------------

    def _build_risk_assessment(
        self,
        highest_risk_level,
        maximum_risk_score,
        average_risk_score,
        event_count,
    ):
        if maximum_risk_score is not None:
            max_score_text = (
                f"{maximum_risk_score:.2f}/100"
            )
        else:
            max_score_text = "not available"

        if average_risk_score is not None:
            average_score_text = (
                f"{average_risk_score:.2f}/100"
            )
        else:
            average_score_text = "not available"

        return {
            "level": highest_risk_level,
            "maximum_score": maximum_risk_score,
            "average_score": average_risk_score,
            "reasoning": (
                f"The incident contains {event_count} correlated attack "
                f"events. The maximum calculated risk score is "
                f"{max_score_text}, while the average risk score is "
                f"{average_score_text}. The overall highest risk level "
                f"is {highest_risk_level}."
            ),
        }

    # ------------------------------------------------------------------
    # CONCLUSION
    # ------------------------------------------------------------------

    def _build_conclusion(
        self,
        primary_attack,
        attack_types,
        event_count,
        highest_risk_level,
        maximum_risk_score,
    ):
        if not primary_attack:
            attack_text = "suspicious network activity"
        elif len(attack_types) == 1:
            attack_text = f"{primary_attack} activity"
        else:
            attack_text = (
                "multiple related attack types, including "
                + ", ".join(attack_types)
            )

        score_text = ""

        if maximum_risk_score is not None:
            score_text = (
                f" The maximum risk score was "
                f"{maximum_risk_score:.2f}/100."
            )

        return (
            f"Based on the available network-flow evidence, TraceX "
            f"identified {event_count} related events consistent with "
            f"{attack_text}. The activity was classified at an overall "
            f"{highest_risk_level} risk level."
            f"{score_text} "
            f"This conclusion describes the observed model and correlation "
            f"evidence; it does not independently establish attacker "
            f"identity, intent, or the complete attack path."
        )

    # ------------------------------------------------------------------
    # LIMITATIONS
    # ------------------------------------------------------------------

    def _build_limitations(
        self,
        correlation_group,
        protocols,
        events,
    ):
        limitations = []

        if not protocols:
            limitations.append(
                "Protocol information is not available in the stored "
                "correlation data."
            )

        has_source_ip = self._events_contain_key(
            events,
            [
                "source_ip",
                "Source IP",
                "Src IP",
                "src_ip",
            ],
        )

        has_destination_ip = self._events_contain_key(
            events,
            [
                "destination_ip",
                "Destination IP",
                "Dst IP",
                "dst_ip",
            ],
        )

        if not has_source_ip:
            limitations.append(
                "Source IP information is not available in the stored "
                "correlation events."
            )

        if not has_destination_ip:
            limitations.append(
                "Destination IP information is not available in the stored "
                "correlation events."
            )

        limitations.append(
            "The explanation is based on the network-flow features and "
            "TraceX model/correlation outputs available to the system."
        )

        limitations.append(
            "The explanation should not be interpreted as proof of attacker "
            "identity, attacker intent, or a complete reconstruction of "
            "the underlying network attack."
        )

        return limitations

    # ------------------------------------------------------------------
    # TIMELINE
    # ------------------------------------------------------------------

    def _build_timeline(self, events):
        timeline = []

        for index, event in enumerate(events, start=1):
            timeline.append({
                "sequence": self._safe_int(
                    event.get("sequence"),
                    index
                ),
                "event_id": event.get("event_id"),
                "record_id": event.get("record_id"),
                "attack_type": event.get("attack_type"),
                "risk_score": self._safe_float(
                    event.get("risk_score")
                ),
                "risk_level": event.get("risk_level"),
                "timestamp": (
                    event.get("timestamp")
                    or event.get("detection_timestamp")
                    or event.get("first_seen")
                ),
            })

        return timeline

    # ------------------------------------------------------------------
    # HELPERS
    # ------------------------------------------------------------------

    def _get_primary_attack(self, attack_types):
        if not attack_types:
            return None

        return attack_types[0]

    def _get_meaningful_reasons(self, reasons):
        meaningful = []

        for reason in reasons:
            if reason is None:
                continue

            reason = str(reason).strip()

            if not reason:
                continue

            # Remove duplicate reasons while preserving order.
            if reason not in meaningful:
                meaningful.append(reason)

        return meaningful

    def _format_time_window(self, first_seen, last_seen):
        if first_seen and last_seen:
            if str(first_seen) == str(last_seen):
                return (
                    f"The correlated events were observed at "
                    f"{first_seen}."
                )

            return (
                f"The correlated activity was observed from "
                f"{first_seen} to {last_seen}."
            )

        if first_seen:
            return f"The correlated activity was first observed at {first_seen}."

        if last_seen:
            return f"The correlated activity was last observed at {last_seen}."

        return (
            "A precise observation time was not available in the "
            "correlation data."
        )

    def _events_contain_key(self, events, possible_keys):
        for event in events:
            if not isinstance(event, dict):
                continue

            for key in possible_keys:
                if key in event and event.get(key) not in (
                    None,
                    "",
                    "N/A",
                ):
                    return True

        return False

    def _clean_list(self, values):
        if values is None:
            return []

        if not isinstance(values, (list, tuple, set)):
            values = [values]

        cleaned = []

        for value in values:
            if value is None:
                continue

            if isinstance(value, float):
                if value != value:
                    continue

            text = str(value).strip()

            if not text:
                continue

            if text not in cleaned:
                cleaned.append(text)

        return cleaned

    def _format_values(self, values):
        return ", ".join(str(value) for value in values)

    def _safe_int(self, value, default=0):
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    def _safe_float(self, value, default=None):
        try:
            if value is None or value == "":
                return default

            return float(value)

        except (TypeError, ValueError):
            return default