import json
import re
import requests
from collections import Counter


class TraceXAIInvestigationEngine:
    """
    Grounded AI investigation engine for TraceX.

    Phase 1 intentionally uses retrieval + deterministic synthesis so the
    endpoint is useful without requiring a heavyweight local LLM or an
    external API. The retrieval layer is designed as the RAG foundation:
    it retrieves attack knowledge and case-specific evidence before the
    investigation narrative is generated.

    The engine never invents attacker identity, intent, credentials,
    processes, hosts, or indicators that are not present in TraceX data.
    """

    KNOWLEDGE_BASE = [
        {
            "id": "ddos",
            "title": "Distributed Denial-of-Service investigation",
            "keywords": ["ddos", "distributed", "denial", "service", "flood"],
            "content": (
                "Investigate whether repeated flows indicate traffic-volume or "
                "request-flooding behavior. Compare event timing, destination "
                "ports, protocols, source/destination information, and risk "
                "scores. Confirm whether activity is sustained or correlated "
                "before concluding that service availability was affected."
            ),
        },
        {
            "id": "dos",
            "title": "Denial-of-Service investigation",
            "keywords": ["dos", "denial", "service", "hulk", "goldeneye", "slowloris", "slowhttptest"],
            "content": (
                "Investigate repeated traffic associated with the same attack "
                "classification. Examine temporal concentration, traffic-rate "
                "features, destination ports, protocols, and correlated events. "
                "Do not infer service impact unless supporting evidence exists."
            ),
        },
        {
            "id": "portscan",
            "title": "Port scanning investigation",
            "keywords": ["portscan", "port", "scan", "scanning", "probe"],
            "content": (
                "Investigate repeated connection attempts and destination-port "
                "patterns. Determine whether multiple ports or related network "
                "flows are involved and correlate the activity over time. Treat "
                "scanning as reconnaissance unless additional evidence supports "
                "a later-stage compromise."
            ),
        },
        {
            "id": "bruteforce",
            "title": "Credential and authentication attack investigation",
            "keywords": ["patator", "brute", "force", "ssh", "ftp", "credential", "authentication"],
            "content": (
                "Investigate repeated authentication-related traffic, target "
                "services, timing, and correlated events. Distinguish repeated "
                "attempts from confirmed account compromise; the network-flow "
                "classification alone does not prove successful authentication."
            ),
        },
        {
            "id": "webattack",
            "title": "Web attack investigation",
            "keywords": ["web", "xss", "sql", "injection", "brute", "force"],
            "content": (
                "Investigate the classified web-attack activity together with "
                "available flow features, destination ports, timing, and case "
                "evidence. Do not claim that a payload executed successfully "
                "unless application or host evidence confirms it."
            ),
        },
        {
            "id": "bot",
            "title": "Bot activity investigation",
            "keywords": ["bot", "botnet", "automated"],
            "content": (
                "Investigate repeated or correlated network behavior associated "
                "with the Bot classification. Review timing, destinations, "
                "protocols, and repeated flow characteristics, while avoiding "
                "claims about command-and-control infrastructure unless present."
            ),
        },
        {
            "id": "infiltration",
            "title": "Infiltration investigation",
            "keywords": ["infiltration", "intrusion", "internal"],
            "content": (
                "Investigate the available network evidence for signs of "
                "suspicious internal activity. Correlate timestamps, network "
                "endpoints, attack classifications, and analyst-provided "
                "evidence before determining the scope of the incident."
            ),
        },
        {
            "id": "heartbleed",
            "title": "Heartbleed investigation",
            "keywords": ["heartbleed", "tls", "ssl", "heartbeat"],
            "content": (
                "Investigate the Heartbleed classification together with the "
                "available network evidence. Confirm affected services and "
                "exposure using additional host or application evidence when "
                "available; the classification alone does not prove data access."
            ),
        },
        {
            "id": "generic",
            "title": "General network incident investigation",
            "keywords": ["network", "traffic", "attack", "incident"],
            "content": (
                "Start with the detection classification and risk score, then "
                "validate the conclusion using flow features, timestamps, "
                "correlated events, and analyst evidence. Separate observed facts "
                "from interpretation and clearly identify missing evidence."
            ),
        },
    ]

    def investigate(self, case_context, question=""):
        if not isinstance(case_context, dict):
         raise ValueError("case_context must be a dictionary.")

    # ---------------------------------------------------------
    # 1. RETRIEVAL / GROUNDING
    # ---------------------------------------------------------
    retrieval_query = self._build_query(case_context, question)
    retrieved = self.retrieve(retrieval_query, top_k=4)

    # These remain deterministic and are used as safety/fallback
    evidence_assessment = self._build_evidence_assessment(case_context)
    fallback_findings = self._build_findings(case_context)
    fallback_next_steps = self._build_next_steps(case_context)
    fallback_limitations = self._build_limitations(case_context)
    fallback_summary = self._build_summary(case_context)

    # ---------------------------------------------------------
    # 2. PREPARE GROUNDED CONTEXT FOR QWEN
    # ---------------------------------------------------------
    llm_context = {
        "case": self._case_summary(case_context),
        "attack_type": case_context.get("attack_type"),
        "severity": case_context.get("severity"),
        "risk_level": case_context.get("risk_level"),
        "risk_score": case_context.get("risk_score"),
        "final_confidence": case_context.get("final_confidence"),
        "evidence_count": case_context.get("evidence_count", 0),
        "evidence": case_context.get("evidence", [])[:10],
        "flow_features": case_context.get("flow_features", {}),
        "attack_types": case_context.get("attack_types", []),
        "correlation": case_context.get("correlation", {}),
        "incident_explanation": case_context.get("incident_explanation"),
        "evidence_keywords": case_context.get("evidence_keywords", []),
        "retrieved_knowledge": retrieved,
    }

    # ---------------------------------------------------------
    # 3. ASK LOCAL QWEN3 MODEL
    # ---------------------------------------------------------
    llm_result = self._call_ollama(
        case_context=llm_context,
        question=question,
    )

    # ---------------------------------------------------------
    # 4. USE LLM RESULT IF SUCCESSFUL
    #    OTHERWISE FALL BACK TO EXISTING ENGINE
    # ---------------------------------------------------------
    if llm_result:
        summary = llm_result.get("summary") or fallback_summary
        findings = llm_result.get("findings") or fallback_findings
        next_steps = (
            llm_result.get("recommended_next_steps")
            or fallback_next_steps
        )
        limitations = (
            llm_result.get("limitations")
            or fallback_limitations
        )

        llm_status = "configured"
        mode = "retrieval_grounded_local_llm"
    else:
        summary = fallback_summary
        findings = fallback_findings
        next_steps = fallback_next_steps
        limitations = fallback_limitations

        llm_status = "unavailable_fallback_used"
        mode = "retrieval_grounded_deterministic_fallback"

    return {
        "engine": "TraceX Grounded AI Investigation Engine",
        "version": "2.0",
        "mode": mode,
        "llm_status": llm_status,
        "question": question.strip() if isinstance(question, str) else "",
        "case": self._case_summary(case_context),
        "retrieved_knowledge": retrieved,
        "findings": findings,
        "evidence_assessment": evidence_assessment,
        "investigation_summary": summary,
        "recommended_next_steps": next_steps,
        "limitations": limitations,
        "grounding": {
            "sources_used": self._grounding_sources(
                case_context,
                retrieved
            ),
            "retrieval_query": retrieval_query,
            "generated_from_case_data": True,
            "local_llm": "qwen3:8b",
            "llm_provider": "Ollama",
            "unsupported_claims_policy": (
                "The investigation must not infer attacker identity, "
                "intent, successful compromise, business impact, or "
                "missing infrastructure unless supported by supplied "
                "TraceX evidence."
            ),
        },
    }

def _call_ollama(self, case_context, question=""):
    """
    Send grounded TraceX case context to the local Qwen3 model
    running through Ollama.
    """

    prompt = f"""
You are the AI investigation assistant inside TraceX,
an AI-powered cybersecurity threat detection,
investigation and response platform.

Your job is to help a human security analyst investigate
the supplied case.

IMPORTANT RULES:

1. Use ONLY the supplied TraceX case data and retrieved knowledge.
2. Do NOT invent IP addresses, users, hosts, credentials,
   processes, malware, attacker identity, attacker intent,
   successful compromise, or business impact.
3. A machine-learning classification is NOT proof of malicious intent.
4. A risk score is NOT proof of compromise.
5. Clearly distinguish observed facts from interpretation.
6. If evidence is missing, explicitly say that evidence is missing.
7. Do not claim that an attack succeeded unless the supplied
   evidence supports that conclusion.
8. Give practical investigation steps that a SOC analyst could perform.
9. Keep the response concise and professional.
10. This is an investigation aid, not an autonomous response system.

USER QUESTION:
{question if question else "Provide an overall investigation of this case."}

TRACE X CASE DATA:
{json.dumps(case_context, indent=2, default=str)}

Return ONLY valid JSON in this exact structure:

{{
    "summary": "A concise investigation summary",

    "findings": [
        "Finding 1",
        "Finding 2",
        "Finding 3"
    ],

    "recommended_next_steps": [
        "Recommended step 1",
        "Recommended step 2",
        "Recommended step 3"
    ],

    "limitations": [
        "Limitation 1",
        "Limitation 2"
    ]
}}
"""

    try:
        response = requests.post(
            "http://localhost:11434/api/chat",
            json={
                "model": "qwen3:8b",
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are a cybersecurity investigation "
                            "assistant for TraceX."
                        ),
                    },
                    {
                        "role": "user",
                        "content": prompt,
                    },
                ],
                "stream": False,
                "format": "json",
                "options": {
                    "temperature": 0.2,
                },
            },
            timeout=180,
        )

        response.raise_for_status()

        data = response.json()

        content = (
            data.get("message", {})
            .get("content", "")
            .strip()
        )

        if not content:
            return None

        result = json.loads(content)

        if not isinstance(result, dict):
            return None

        return result

    except Exception as exc:
        print(
            f"[TraceX AI] Ollama request failed: {exc}"
        )
        return None


    def retrieve(self, query, top_k=4):
        tokens = self._tokenize(query)
        scored = []

        for document in self.KNOWLEDGE_BASE:
            keyword_tokens = set(self._tokenize(" ".join(document["keywords"])))
            title_tokens = set(self._tokenize(document["title"]))
            content_tokens = set(self._tokenize(document["content"]))

            keyword_overlap = len(tokens & keyword_tokens)
            title_overlap = len(tokens & title_tokens)
            content_overlap = len(tokens & content_tokens)
            score = (keyword_overlap * 5) + (title_overlap * 3) + content_overlap

            if score > 0:
                scored.append((score, document))

        if not scored:
            generic = next(
                document for document in self.KNOWLEDGE_BASE
                if document["id"] == "generic"
            )
            scored = [(1, generic)]

        scored.sort(key=lambda item: (-item[0], item[1]["id"]))

        results = []
        for score, document in scored[:max(1, min(int(top_k), 10))]:
            results.append({
                "document_id": document["id"],
                "title": document["title"],
                "relevance_score": score,
                "content": document["content"],
            })

        return results

    def _build_query(self, context, question):
        parts = [
            str(context.get("attack_type") or ""),
            str(context.get("severity") or ""),
            str(context.get("risk_level") or ""),
            " ".join(context.get("attack_types", []) or []),
            " ".join(context.get("evidence_keywords", []) or []),
            question or "",
        ]
        return " ".join(part for part in parts if part).strip()

    def _case_summary(self, context):
        return {
            "case_id": context.get("case_id"),
            "case_number": context.get("case_number"),
            "title": context.get("title"),
            "status": context.get("status"),
            "severity": context.get("severity"),
            "priority": context.get("priority"),
            "attack_type": context.get("attack_type"),
            "risk_score": self._safe_float(context.get("risk_score"), 0.0),
        }

    def _build_findings(self, context):
        findings = []
        attack_type = context.get("attack_type") or "suspicious network activity"
        risk_level = context.get("risk_level") or context.get("severity") or "UNKNOWN"
        risk_score = self._safe_float(context.get("risk_score"), 0.0)
        confidence = self._safe_float(context.get("final_confidence"), None)

        findings.append({
            "type": "classification",
            "severity": "HIGH" if str(risk_level).upper() in {"HIGH", "CRITICAL"} else "MEDIUM",
            "title": "Detected activity",
            "description": (
                f"TraceX classified the case as {attack_type}. This finding is based on "
                "the stored detection result and should be interpreted together with "
                "the supporting evidence."
            ),
        })

        findings.append({
            "type": "risk",
            "severity": str(risk_level).upper(),
            "title": "Risk assessment",
            "description": (
                f"The stored TraceX risk score is {risk_score:.2f}/100 with an overall "
                f"risk level of {str(risk_level).upper()}."
            ),
        })

        if confidence is not None:
            findings.append({
                "type": "confidence",
                "severity": "INFO",
                "title": "Model confidence",
                "description": (
                    f"The final detection confidence recorded for this event is "
                    f"{confidence:.4f}. Confidence is model output and is not equivalent "
                    "to proof of malicious intent."
                ),
            })

        correlation = context.get("correlation") or {}
        if correlation:
            findings.append({
                "type": "correlation",
                "severity": "HIGH" if correlation.get("event_count", 0) > 1 else "INFO",
                "title": "Correlated activity",
                "description": (
                    f"The detection is associated with correlation group "
                    f"{correlation.get('correlation_id', 'N/A')} containing "
                    f"{correlation.get('event_count', 0)} related events."
                ),
            })

        evidence_count = context.get("evidence_count", 0)
        findings.append({
            "type": "evidence",
            "severity": "INFO" if evidence_count else "MEDIUM",
            "title": "Case evidence coverage",
            "description": (
                f"The case currently contains {evidence_count} analyst evidence item(s). "
                + (
                    "These items should be used to validate the detection and refine the incident scope."
                    if evidence_count
                    else "Additional evidence should be collected before making a high-confidence incident conclusion."
                )
            ),
        })

        return findings

    def _build_evidence_assessment(self, context):
        assessment = []
        evidence = context.get("evidence", []) or []

        for item in evidence[:10]:
            observed = str(item.get("observed_evidence") or "").strip()
            interpretation = str(item.get("analyst_interpretation") or "").strip()
            assessment.append({
                "evidence_id": item.get("id"),
                "source": item.get("source"),
                "relevance": item.get("relevance"),
                "observed_evidence": observed,
                "analyst_interpretation": interpretation,
                "assessment": (
                    "Observed evidence is available for review. Analyst interpretation is "
                    "kept separate from the observed fact."
                    if observed else
                    "This evidence item does not contain an observed-evidence description."
                ),
            })

        if not assessment:
            assessment.append({
                "evidence_id": None,
                "source": "TraceX case record",
                "relevance": "MEDIUM",
                "observed_evidence": "No case evidence has been recorded.",
                "analyst_interpretation": "",
                "assessment": "Evidence coverage is currently insufficient for detailed validation.",
            })

        return assessment

    def _build_next_steps(self, context):
        steps = []
        attack_type = str(context.get("attack_type") or "").lower()
        evidence_count = int(context.get("evidence_count") or 0)
        correlation = context.get("correlation") or {}

        if evidence_count == 0:
            steps.append({
                "priority": "HIGH",
                "action": "Collect and record supporting evidence",
                "reason": "The case has no analyst-recorded evidence yet.",
            })

        if correlation:
            steps.append({
                "priority": "HIGH",
                "action": "Review the correlated event sequence",
                "reason": (
                    f"Correlation group {correlation.get('correlation_id', 'N/A')} contains "
                    f"{correlation.get('event_count', 0)} related event(s)."
                ),
            })

        if "portscan" in attack_type:
            action = "Validate targeted ports and affected endpoints"
        elif any(term in attack_type for term in ["brute", "patator"]):
            action = "Validate authentication targets and confirm whether compromise occurred"
        elif any(term in attack_type for term in ["ddos", "dos"]):
            action = "Validate traffic concentration, affected service, and time window"
        elif any(term in attack_type for term in ["sql", "xss", "web attack"]):
            action = "Validate the application-side impact using web or host evidence"
        else:
            action = "Validate the detected network behavior against additional host or application evidence"

        steps.append({
            "priority": "MEDIUM",
            "action": action,
            "reason": "The network-flow classification should be corroborated before final incident conclusions are made.",
        })

        steps.append({
            "priority": "MEDIUM",
            "action": "Review model explainability and risk components",
            "reason": "This helps the analyst understand why TraceX classified and prioritized the event.",
        })

        return steps

    def _build_limitations(self, context):
        limitations = []
        if not context.get("evidence"):
            limitations.append("No analyst-recorded case evidence is available.")
        if not context.get("correlation"):
            limitations.append("No correlation group was linked to this detection.")
        if not context.get("flow_features"):
            limitations.append("Stored network-flow features are unavailable for this case.")

        limitations.extend([
            "The investigation is grounded in stored TraceX detection, evidence, and correlation data.",
            "The classification does not by itself prove attacker identity, intent, successful compromise, or business impact.",
            "Human analyst review remains required before containment, remediation, or case closure decisions.",
        ])
        return limitations

    def _build_summary(self, context):
        attack_type = context.get("attack_type") or "suspicious network activity"
        risk_level = str(context.get("risk_level") or context.get("severity") or "UNKNOWN").upper()
        risk_score = self._safe_float(context.get("risk_score"), 0.0)
        evidence_count = int(context.get("evidence_count") or 0)
        correlation = context.get("correlation") or {}

        correlation_text = (
            f" The detection is linked to {correlation.get('event_count', 0)} correlated event(s)."
            if correlation else
            " No correlation group is currently linked to the detection."
        )

        return (
            f"TraceX identified {attack_type} with a risk score of {risk_score:.2f}/100 "
            f"and an overall {risk_level} risk level. The case contains {evidence_count} "
            f"recorded evidence item(s).{correlation_text} "
            "The current assessment is a grounded investigation aid and should be validated "
            "by an analyst before response or closure."
        )

    def _grounding_sources(self, context, retrieved):
        sources = ["case_record", "detection_result"]
        if context.get("flow_features"):
            sources.append("network_flow_features")
        if context.get("evidence"):
            sources.append("case_evidence")
        if context.get("correlation"):
            sources.append("event_correlation")
        if context.get("incident_explanation"):
            sources.append("incident_explanation")
        sources.extend(f"knowledge:{item['document_id']}" for item in retrieved)
        return sources

    def _tokenize(self, text):
        return {
            token
            for token in re.findall(r"[a-z0-9]+", str(text).lower())
            if len(token) > 2
        }

    def _safe_float(self, value, default=None):
        try:
            if value is None or value == "":
                return default
            return float(value)
        except (TypeError, ValueError):
            return default
