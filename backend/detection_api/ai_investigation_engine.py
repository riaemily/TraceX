import json
import re
import requests


class TraceXAIInvestigationEngine:
    """
    Grounded AI investigation engine for TraceX.

    Pipeline:
        1. TraceX case data
        2. Retrieval from cybersecurity knowledge base
        3. Grounded evidence assessment
        4. Local Qwen3:8b through Ollama
        5. Structured investigation result
        6. Deterministic fallback if Ollama is unavailable

    The engine must not invent attacker identity, credentials,
    hosts, processes, successful compromise, intent or business impact.
    """

    OLLAMA_URL = "http://localhost:11434/api/chat"
    MODEL_NAME = "qwen3:8b"
    OLLAMA_TIMEOUT = 300

    KNOWLEDGE_BASE = [
        {
            "id": "ddos",
            "title": "Distributed Denial-of-Service investigation",
            "keywords": [
                "ddos", "distributed", "denial", "service", "flood"
            ],
            "content": (
                "Investigate whether repeated flows indicate traffic-volume "
                "or request-flooding behavior. Compare event timing, destination "
                "ports, protocols, source and destination information, and risk "
                "scores. Confirm whether activity is sustained or correlated "
                "before concluding that service availability was affected."
            ),
        },
        {
            "id": "dos",
            "title": "Denial-of-Service investigation",
            "keywords": [
                "dos", "denial", "service", "hulk", "goldeneye",
                "slowloris", "slowhttptest"
            ],
            "content": (
                "Investigate repeated traffic associated with the same attack "
                "classification. Examine temporal concentration, traffic-rate "
                "features, destination ports, protocols and correlated events. "
                "Do not infer service impact unless supporting evidence exists."
            ),
        },
        {
            "id": "portscan",
            "title": "Port scanning investigation",
            "keywords": [
                "portscan", "port", "scan", "scanning", "probe"
            ],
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
            "keywords": [
                "patator", "brute", "force", "ssh", "ftp",
                "credential", "authentication"
            ],
            "content": (
                "Investigate repeated authentication-related traffic, target "
                "services, timing and correlated events. Distinguish repeated "
                "attempts from confirmed account compromise. Network-flow "
                "classification alone does not prove successful authentication."
            ),
        },
        {
            "id": "webattack",
            "title": "Web attack investigation",
            "keywords": [
                "web", "xss", "sql", "injection", "brute", "force"
            ],
            "content": (
                "Investigate classified web-attack activity together with "
                "available flow features, destination ports, timing and case "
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
                "protocols and repeated flow characteristics. Avoid claims about "
                "command-and-control infrastructure unless present in evidence."
            ),
        },
        {
            "id": "infiltration",
            "title": "Infiltration investigation",
            "keywords": ["infiltration", "intrusion", "internal"],
            "content": (
                "Investigate available network evidence for signs of suspicious "
                "internal activity. Correlate timestamps, network endpoints, "
                "attack classifications and analyst-provided evidence before "
                "determining the scope of the incident."
            ),
        },
        {
            "id": "heartbleed",
            "title": "Heartbleed investigation",
            "keywords": ["heartbleed", "tls", "ssl", "heartbeat"],
            "content": (
                "Investigate the Heartbleed classification together with "
                "available network evidence. Confirm affected services and "
                "exposure using additional host or application evidence when "
                "available. Classification alone does not prove data access."
            ),
        },
        {
            "id": "generic",
            "title": "General network incident investigation",
            "keywords": ["network", "traffic", "attack", "incident"],
            "content": (
                "Start with the detection classification and risk score, then "
                "validate the conclusion using flow features, timestamps, "
                "correlated events and analyst evidence. Separate observed facts "
                "from interpretation and clearly identify missing evidence."
            ),
        },
    ]

    # ============================================================
    # MAIN INVESTIGATION
    # ============================================================

    def investigate(self, case_context, question=""):

        if not isinstance(case_context, dict):
            raise ValueError("case_context must be a dictionary.")

        question = (
            question.strip()
            if isinstance(question, str)
            else ""
        )

        print("[TraceX AI] Building grounded investigation...")

        # 1. Retrieval
        retrieval_query = self._build_query(
            case_context,
            question
        )

        retrieved = self.retrieve(
            retrieval_query,
            top_k=4
        )

        # 2. Deterministic fallback data
        evidence_assessment = self._build_evidence_assessment(
            case_context
        )

        fallback_findings = self._build_findings(
            case_context
        )

        fallback_next_steps = self._build_next_steps(
            case_context
        )

        fallback_limitations = self._build_limitations(
            case_context
        )

        fallback_summary = self._build_summary(
            case_context
        )

        # 3. Prepare limited, grounded context for Qwen
        llm_context = {
            "case": self._case_summary(case_context),
            "attack_type": case_context.get("attack_type"),
            "severity": case_context.get("severity"),
            "risk_level": case_context.get("risk_level"),
            "risk_score": case_context.get("risk_score"),
            "final_confidence": case_context.get("final_confidence"),
            "evidence_count": case_context.get("evidence_count", 0),
            "evidence": (
                case_context.get("evidence", []) or []
            )[:10],
            "flow_features": case_context.get("flow_features", {}),
            "attack_types": case_context.get("attack_types", []),
            "correlation": case_context.get("correlation", {}),
            "incident_explanation": case_context.get(
                "incident_explanation"
            ),
            "evidence_keywords": case_context.get(
                "evidence_keywords", []
            ),
            "retrieved_knowledge": retrieved,
        }

        # 4. Ask Qwen. A failure returns None, not an exception.
        llm_result = self._call_ollama(
            case_context=llm_context,
            question=question,
        )

        # 5. Choose LLM result or deterministic fallback
        if llm_result:

            summary = (
                llm_result.get("summary")
                or llm_result.get("investigation_summary")
                or fallback_summary
            )

            findings = (
                llm_result.get("findings")
                or fallback_findings
            )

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

        # 6. Normalize every list before returning
        findings = self._normalize_list(findings)
        next_steps = self._normalize_list(next_steps)
        limitations = self._normalize_list(limitations)

        return {
            "engine": "TraceX Grounded AI Investigation Engine",
            "version": "4.0",
            "mode": mode,
            "llm_status": llm_status,
            "question": question,

            "case": self._case_summary(case_context),

            "retrieved_knowledge": retrieved,

            "findings": findings,

            "evidence_assessment": evidence_assessment,

            "summary": summary,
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
                "local_llm": self.MODEL_NAME,
                "llm_provider": "Ollama",
                "unsupported_claims_policy": (
                    "Do not infer attacker identity, intent, successful "
                    "compromise, business impact or missing infrastructure "
                    "unless supported by supplied TraceX evidence."
                ),
            },
        }

    # ============================================================
    # OLLAMA / QWEN3
    # ============================================================

    def _call_ollama(self, case_context, question=""):

        prompt = f"""
You are the AI investigation assistant inside TraceX,
an AI-powered cybersecurity threat detection,
investigation and response platform.

Your role is to assist a human SOC analyst.

STRICT INVESTIGATION RULES:

1. Use ONLY the supplied TraceX case data and retrieved knowledge.

2. Never invent:
   - IP addresses
   - users
   - hosts
   - credentials
   - processes
   - malware
   - attacker identity
   - attacker intent
   - successful compromise
   - business impact
   - infrastructure

3. A machine-learning classification is not proof of malicious intent.

4. A risk score is not proof of compromise.

5. Model confidence is not independent evidence.

6. Distinguish observed facts from interpretations.

7. If evidence is missing, explicitly identify it.

8. Do not claim that an attack succeeded unless supplied evidence
   supports that conclusion.

9. Do not invent normal-traffic baselines or abnormality thresholds.

10. Give practical investigation steps relevant to the detected attack.

11. Answer the analyst's question directly.

12. Keep the response concise, specific and professional.

13. This is an investigation aid, not an autonomous response system.

ANALYST QUESTION:
{question or "Provide an overall investigation of this case."}

TRACE X CASE DATA:
{json.dumps(case_context, indent=2, default=str)}

Return ONLY valid JSON in this structure:

{{
    "summary": "Concise case-specific investigation summary",
    "findings": [
        "Observed fact or clearly labelled interpretation"
    ],
    "recommended_next_steps": [
        "Specific action for the analyst"
    ],
    "limitations": [
        "Missing evidence or investigation limitation"
    ]
}}

Do not return Markdown.
Do not return code fences.
Do not return additional text.
"""

        try:

            print(
                "[TraceX AI] Sending investigation to Ollama/Qwen3..."
            )

            response = requests.post(
                self.OLLAMA_URL,
                json={
                    "model": self.MODEL_NAME,

                    "messages": [
                        {
                            "role": "system",
                            "content": (
                                "You are a careful cybersecurity SOC "
                                "investigation assistant. Use only supplied "
                                "evidence. Return valid JSON only."
                            ),
                        },
                        {
                            "role": "user",
                            "content": prompt,
                        },
                    ],

                    "stream": False,
                    "format": "json",

                    # Disable Qwen3's extended thinking mode.
                    "think": False,

                    "options": {
                        "temperature": 0.2,
                        "top_p": 0.9,
                        "num_predict": 600,
                    },

                    "keep_alive": "10m",
                },
                timeout=self.OLLAMA_TIMEOUT,
            )

            response.raise_for_status()

            data = response.json()

            message = data.get("message") or {}

            content = str(
                message.get("content") or ""
            ).strip()

            if not content:
                print("[TraceX AI] Ollama returned empty content.")
                return None

            try:
                result = json.loads(content)

            except json.JSONDecodeError:

                print(
                    "[TraceX AI] Response was not direct JSON. "
                    "Attempting JSON extraction..."
                )

                cleaned = self._extract_json(content)

                if not cleaned:
                    print("[TraceX AI] Could not recover JSON.")
                    return None

                try:
                    result = json.loads(cleaned)

                except json.JSONDecodeError:
                    print("[TraceX AI] Extracted JSON is invalid.")
                    return None

            if not isinstance(result, dict):
                print("[TraceX AI] JSON response is not an object.")
                return None

            # Validate the response structure.
            result["summary"] = (
                result.get("summary")
                or result.get("investigation_summary")
                or ""
            )

            result["findings"] = self._normalize_list(
                result.get("findings")
            )

            result["recommended_next_steps"] = self._normalize_list(
                result.get("recommended_next_steps")
            )

            result["limitations"] = self._normalize_list(
                result.get("limitations")
            )

            if not result["summary"]:
                print("[TraceX AI] Response has no summary.")
                return None

            print(
                "[TraceX AI] Qwen3 investigation completed successfully."
            )

            return result

        except requests.exceptions.Timeout:

            print(
                "[TraceX AI] Ollama timeout after "
                f"{self.OLLAMA_TIMEOUT} seconds. "
                "Using deterministic fallback."
            )

            return None

        except requests.exceptions.ConnectionError:

            print(
                "[TraceX AI] Cannot connect to Ollama at "
                f"{self.OLLAMA_URL}. Using deterministic fallback."
            )

            return None

        except requests.exceptions.RequestException as exc:

            print(
                f"[TraceX AI] Ollama request failed: {exc}"
            )

            return None

        except (ValueError, TypeError, KeyError) as exc:

            print(
                f"[TraceX AI] Invalid Ollama response: {exc}"
            )

            return None

        except Exception as exc:

            print(
                f"[TraceX AI] Unexpected Ollama error: {exc}"
            )

            return None

    # ============================================================
    # JSON HELPERS
    # ============================================================

    def _extract_json(self, text):

        if not text:
            return None

        text = text.strip()

        text = re.sub(
            r"^```(?:json)?\s*",
            "",
            text,
            flags=re.IGNORECASE,
        )

        text = re.sub(
            r"\s*```$",
            "",
            text,
            flags=re.IGNORECASE,
        )

        text = text.strip()

        if text.startswith("{") and text.endswith("}"):
            return text

        start = text.find("{")
        end = text.rfind("}")

        if start != -1 and end != -1 and end > start:
            return text[start:end + 1]

        return None

    def _normalize_list(self, value):
        """
        Always return a list.

        Supports strings, lists, dictionaries and None.
        This method MUST remain indented inside the class.
        """

        if value is None:
            return []

        if isinstance(value, str):
            return [value] if value.strip() else []

        if isinstance(value, dict):
            return [value]

        if not isinstance(value, list):
            return [str(value)]

        normalized = []

        for item in value:

            if item is None:
                continue

            if isinstance(item, str):
                if item.strip():
                    normalized.append(item)

            elif isinstance(item, dict):
                normalized.append(item)

            else:
                normalized.append(str(item))

        return normalized

    # ============================================================
    # RETRIEVAL
    # ============================================================

    def retrieve(self, query, top_k=4):

        tokens = self._tokenize(query)

        scored = []

        for document in self.KNOWLEDGE_BASE:

            keyword_tokens = self._tokenize(
                " ".join(document["keywords"])
            )

            title_tokens = self._tokenize(
                document["title"]
            )

            content_tokens = self._tokenize(
                document["content"]
            )

            keyword_overlap = len(tokens & keyword_tokens)
            title_overlap = len(tokens & title_tokens)
            content_overlap = len(tokens & content_tokens)

            score = (
                keyword_overlap * 5
                + title_overlap * 3
                + content_overlap
            )

            if score > 0:
                scored.append((score, document))

        if not scored:

            generic = next(
                document
                for document in self.KNOWLEDGE_BASE
                if document["id"] == "generic"
            )

            scored = [(1, generic)]

        scored.sort(
            key=lambda item: (-item[0], item[1]["id"])
        )

        results = []

        limit = max(1, min(int(top_k), 10))

        for score, document in scored[:limit]:

            results.append({
                "document_id": document["id"],
                "title": document["title"],
                "relevance_score": score,
                "content": document["content"],
            })

        return results

    # ============================================================
    # QUERY BUILDING
    # ============================================================

    def _build_query(self, context, question):

        parts = [
            str(context.get("attack_type") or ""),
            str(context.get("severity") or ""),
            str(context.get("risk_level") or ""),
            " ".join(
                str(x)
                for x in (context.get("attack_types") or [])
            ),
            " ".join(
                str(x)
                for x in (context.get("evidence_keywords") or [])
            ),
            question or "",
        ]

        return " ".join(
            part for part in parts if part
        ).strip()

    # ============================================================
    # CASE SUMMARY
    # ============================================================

    def _case_summary(self, context):

        return {
            "case_id": context.get("case_id"),
            "case_number": context.get("case_number"),
            "title": context.get("title"),
            "status": context.get("status"),
            "severity": context.get("severity"),
            "priority": context.get("priority"),
            "attack_type": context.get("attack_type"),
            "risk_score": self._safe_float(
                context.get("risk_score"),
                0.0
            ),
        }

    # ============================================================
    # DETERMINISTIC FINDINGS
    # ============================================================

    def _build_findings(self, context):

        findings = []

        attack_type = (
            context.get("attack_type")
            or "suspicious network activity"
        )

        risk_level = (
            context.get("risk_level")
            or context.get("severity")
            or "UNKNOWN"
        )

        risk_score = self._safe_float(
            context.get("risk_score"),
            0.0
        )

        confidence = self._safe_float(
            context.get("final_confidence"),
            None
        )

        findings.append({
            "type": "classification",
            "severity": (
                "HIGH"
                if str(risk_level).upper() in {"HIGH", "CRITICAL"}
                else "MEDIUM"
            ),
            "title": "Detected activity",
            "description": (
                f"TraceX classified the case as {attack_type}. "
                "This is the stored detection classification and "
                "should be interpreted together with supporting evidence."
            ),
        })

        findings.append({
            "type": "risk",
            "severity": str(risk_level).upper(),
            "title": "Risk assessment",
            "description": (
                f"The stored TraceX risk score is {risk_score:.2f}/100 "
                f"with an overall risk level of {str(risk_level).upper()}."
            ),
        })

        if confidence is not None:

            findings.append({
                "type": "confidence",
                "severity": "INFO",
                "title": "Model confidence",
                "description": (
                    f"The final detection confidence recorded for this "
                    f"event is {confidence:.4f}. This is model output "
                    "and is not independent proof of malicious activity."
                ),
            })

        correlation = context.get("correlation") or {}

        if correlation:

            findings.append({
                "type": "correlation",
                "severity": (
                    "HIGH"
                    if self._safe_float(
                        correlation.get("event_count"), 0
                    ) > 1
                    else "INFO"
                ),
                "title": "Correlated activity",
                "description": (
                    "The detection is associated with correlation group "
                    f"{correlation.get('correlation_id', 'N/A')} "
                    f"containing {correlation.get('event_count', 0)} "
                    "related events."
                ),
            })

        evidence_count = self._safe_int(
            context.get("evidence_count"),
            0
        )

        findings.append({
            "type": "evidence",
            "severity": "INFO" if evidence_count else "MEDIUM",
            "title": "Case evidence coverage",
            "description": (
                f"The case currently contains {evidence_count} "
                "analyst-recorded evidence item(s). "
                + (
                    "These items should be reviewed to validate "
                    "the detection and refine the incident scope."
                    if evidence_count
                    else
                    "No analyst-recorded case evidence is currently "
                    "available. Collect supporting evidence before "
                    "making a final incident conclusion."
                )
            ),
        })

        return findings

    # ============================================================
    # EVIDENCE ASSESSMENT
    # ============================================================

    def _build_evidence_assessment(self, context):

        assessment = []

        evidence = context.get("evidence") or []

        for item in evidence[:10]:

            if not isinstance(item, dict):
                continue

            observed = str(
                item.get("observed_evidence") or ""
            ).strip()

            interpretation = str(
                item.get("analyst_interpretation") or ""
            ).strip()

            assessment.append({
                "evidence_id": item.get("id"),
                "source": item.get("source"),
                "relevance": item.get("relevance"),
                "observed_evidence": observed,
                "analyst_interpretation": interpretation,
                "assessment": (
                    "Observed evidence is available for review. "
                    "Analyst interpretation is kept separate from "
                    "the observed fact."
                    if observed
                    else
                    "This evidence item does not contain an "
                    "observed-evidence description."
                ),
            })

        if not assessment:

            assessment.append({
                "evidence_id": None,
                "source": "TraceX case record",
                "relevance": "MEDIUM",
                "observed_evidence": (
                    "No case evidence has been recorded."
                ),
                "analyst_interpretation": "",
                "assessment": (
                    "Evidence coverage is currently insufficient "
                    "for detailed validation."
                ),
            })

        return assessment

    # ============================================================
    # RECOMMENDED NEXT STEPS
    # ============================================================

    def _build_next_steps(self, context):

        steps = []

        attack_type = str(
            context.get("attack_type") or ""
        ).lower()

        evidence_count = self._safe_int(
            context.get("evidence_count"),
            0
        )

        correlation = context.get("correlation") or {}

        if evidence_count == 0:

            steps.append({
                "priority": "HIGH",
                "action": "Collect and record supporting evidence",
                "reason": (
                    "The case has no analyst-recorded evidence yet."
                ),
            })

        if correlation:

            steps.append({
                "priority": "HIGH",
                "action": "Review the correlated event sequence",
                "reason": (
                    f"Correlation group "
                    f"{correlation.get('correlation_id', 'N/A')} "
                    f"contains {correlation.get('event_count', 0)} "
                    "related event(s)."
                ),
            })

        if "portscan" in attack_type or "port scan" in attack_type:

            action = (
                "Validate targeted ports and affected endpoints"
            )

        elif any(
            term in attack_type
            for term in ["brute", "patator"]
        ):

            action = (
                "Review authentication targets and determine "
                "whether any successful authentication is recorded"
            )

        elif "ddos" in attack_type or "dos" in attack_type:

            action = (
                "Validate traffic concentration, affected service "
                "and the relevant time window"
            )

        elif any(
            term in attack_type
            for term in ["sql", "xss", "web attack"]
        ):

            action = (
                "Validate application-side impact using available "
                "web-server or host evidence"
            )

        else:

            action = (
                "Validate the detected network behavior against "
                "additional host or application evidence"
            )

        steps.append({
            "priority": "MEDIUM",
            "action": action,
            "reason": (
                "The network-flow classification should be "
                "corroborated before final incident conclusions."
            ),
        })

        steps.append({
            "priority": "MEDIUM",
            "action": "Review model explainability and risk components",
            "reason": (
                "This helps the analyst understand why TraceX "
                "classified and prioritized the event."
            ),
        })

        return steps

    # ============================================================
    # LIMITATIONS
    # ============================================================

    def _build_limitations(self, context):

        limitations = []

        if not context.get("evidence"):

            limitations.append(
                "No analyst-recorded case evidence is available."
            )

        if not context.get("correlation"):

            limitations.append(
                "No correlation group was linked to this detection."
            )

        if not context.get("flow_features"):

            limitations.append(
                "Stored network-flow features are unavailable "
                "for this case."
            )

        limitations.extend([
            (
                "The investigation is grounded in stored TraceX "
                "detection, evidence and correlation data."
            ),
            (
                "The classification does not by itself prove "
                "attacker identity, intent, successful compromise "
                "or business impact."
            ),
            (
                "Human analyst review remains required before "
                "containment, remediation or case closure decisions."
            ),
        ])

        return limitations

    # ============================================================
    # SUMMARY
    # ============================================================

    def _build_summary(self, context):

        attack_type = (
            context.get("attack_type")
            or "suspicious network activity"
        )

        risk_level = str(
            context.get("risk_level")
            or context.get("severity")
            or "UNKNOWN"
        ).upper()

        risk_score = self._safe_float(
            context.get("risk_score"),
            0.0
        )

        evidence_count = self._safe_int(
            context.get("evidence_count"),
            0
        )

        correlation = context.get("correlation") or {}

        if correlation:

            correlation_text = (
                f" The detection is linked to "
                f"{correlation.get('event_count', 0)} "
                "correlated event(s)."
            )

        else:

            correlation_text = (
                " No correlation group is currently linked "
                "to the detection."
            )

        return (
            f"TraceX identified {attack_type} with a risk score of "
            f"{risk_score:.2f}/100 and an overall {risk_level} risk level. "
            f"The case contains {evidence_count} recorded evidence item(s)."
            f"{correlation_text} The current assessment is an investigation "
            "aid and should be validated by an analyst before response "
            "or closure."
        )

    # ============================================================
    # GROUNDING SOURCES
    # ============================================================

    def _grounding_sources(self, context, retrieved):

        sources = [
            "case_record",
            "detection_result",
        ]

        if context.get("flow_features"):
            sources.append("network_flow_features")

        if context.get("evidence"):
            sources.append("case_evidence")

        if context.get("correlation"):
            sources.append("event_correlation")

        if context.get("incident_explanation"):
            sources.append("incident_explanation")

        sources.extend(
            f"knowledge:{item['document_id']}"
            for item in retrieved
        )

        return sources

    # ============================================================
    # TOKENIZATION
    # ============================================================

    def _tokenize(self, text):

        return {
            token
            for token in re.findall(
                r"[a-z0-9]+",
                str(text).lower()
            )
            if len(token) > 2
        }

    # ============================================================
    # SAFE CONVERSION HELPERS
    # ============================================================

    def _safe_float(self, value, default=None):

        try:

            if value is None or value == "":
                return default

            return float(value)

        except (TypeError, ValueError, OverflowError):

            return default

    def _safe_int(self, value, default=0):

        try:

            if value is None or value == "":
                return default

            return int(float(value))

        except (TypeError, ValueError, OverflowError):

            return default