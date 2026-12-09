"""
TraceX Risk Scoring Engine

Risk Score Formula:

    Risk Score =
        0.50 * Attack Severity
        + 0.25 * Detection Confidence
        + 0.15 * Additional Evidence
        + 0.10 * Model Escalation

All components are normalized to 0-100.

Risk Levels:

    0-24   -> LOW
    25-49  -> MEDIUM
    50-74  -> HIGH
    75-100 -> CRITICAL
"""


# ============================================================
# ATTACK SEVERITY TABLE
# ============================================================

ATTACK_SEVERITY = {
    "BENIGN": 0,

    "PortScan": 40,

    "Bot": 55,

    "FTP-Patator": 60,
    "SSH-Patator": 60,

    "DoS Slowhttptest": 65,
    "DoS slowloris": 65,

    "DoS GoldenEye": 70,
    "DoS Hulk": 75,

    "Web Attack Brute Force": 75,
    "Web Attack XSS": 80,

    "DDoS": 85,

    "Web Attack Sql Injection": 90,

    "Infiltration": 95,
    "Heartbleed": 95,
}


# ============================================================
# RISK WEIGHTS
# ============================================================

ATTACK_SEVERITY_WEIGHT = 0.50
CONFIDENCE_WEIGHT = 0.25
EVIDENCE_WEIGHT = 0.15
ESCALATION_WEIGHT = 0.10


# ============================================================
# RISK THRESHOLDS
# ============================================================

RISK_LEVELS = {
    "LOW": (0, 24),
    "MEDIUM": (25, 49),
    "HIGH": (50, 74),
    "CRITICAL": (75, 100),
}


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def clamp(value, minimum=0.0, maximum=100.0):
    """
    Keep a numeric value inside a fixed range.
    """

    return max(
        minimum,
        min(float(value), maximum)
    )


def get_attack_severity(attack_type):
    """
    Return the documented severity score for an attack type.

    Unknown attack types receive a conservative default
    severity of 50 rather than silently being treated as benign.
    """

    if not attack_type:
        return 0.0

    attack_type = str(attack_type).strip()

    if attack_type.upper() == "BENIGN":
        return 0.0

    return float(
        ATTACK_SEVERITY.get(
            attack_type,
            50
        )
    )


def get_confidence_score(final_confidence):
    """
    Convert ML confidence from 0-1 to 0-100.
    """

    try:
        confidence = float(final_confidence)
    except (TypeError, ValueError):
        confidence = 0.0

    return clamp(confidence * 100.0)


def get_evidence_score(specialist_used):
    """
    Additional evidence component.

    Specialist involvement indicates that the
    hierarchical detection pipeline required
    additional classification evidence.
    """

    return 75.0 if bool(specialist_used) else 0.0


def get_escalation_score(prediction_changed):
    """
    Model escalation component.

    A prediction change means that the specialist
    modified the primary model's prediction.
    """

    return 100.0 if bool(prediction_changed) else 0.0


def get_risk_level(risk_score):
    """
    Convert a 0-100 risk score into a risk category.
    """

    score = clamp(risk_score)

    if score <= 24:
        return "LOW"

    if score <= 49:
        return "MEDIUM"

    if score <= 74:
        return "HIGH"

    return "CRITICAL"


# ============================================================
# MAIN RISK CALCULATION
# ============================================================

def calculate_risk(
    final_prediction,
    final_confidence,
    specialist_used=False,
    prediction_changed=False
):
    """
    Calculate the TraceX risk score.

    Formula:

        Risk =
            0.50 * Attack Severity
            + 0.25 * Detection Confidence
            + 0.15 * Additional Evidence
            + 0.10 * Model Escalation

    Returns a dictionary containing all components,
    the final score and the risk level.
    """

    attack_type = str(
        final_prediction
    ).strip()

    # --------------------------------------------------------
    # BENIGN TRAFFIC
    # --------------------------------------------------------

    if attack_type.upper() == "BENIGN":

        return {
            "risk_score": 0.0,
            "risk_level": "LOW",
            "attack_severity": 0.0,
            "confidence_score": get_confidence_score(
                final_confidence
            ),
            "evidence_score": 0.0,
            "escalation_score": 0.0,
        }

    # --------------------------------------------------------
    # COMPONENT SCORES
    # --------------------------------------------------------

    attack_severity = get_attack_severity(
        attack_type
    )

    confidence_score = get_confidence_score(
        final_confidence
    )

    evidence_score = get_evidence_score(
        specialist_used
    )

    escalation_score = get_escalation_score(
        prediction_changed
    )

    # --------------------------------------------------------
    # WEIGHTED RISK SCORE
    # --------------------------------------------------------

    risk_score = (
        ATTACK_SEVERITY_WEIGHT
        * attack_severity
        +
        CONFIDENCE_WEIGHT
        * confidence_score
        +
        EVIDENCE_WEIGHT
        * evidence_score
        +
        ESCALATION_WEIGHT
        * escalation_score
    )

    risk_score = clamp(
        risk_score
    )

    risk_level = get_risk_level(
        risk_score
    )

    return {
        "risk_score": round(
            risk_score,
            2
        ),

        "risk_level": risk_level,

        "attack_severity": round(
            attack_severity,
            2
        ),

        "confidence_score": round(
            confidence_score,
            2
        ),

        "evidence_score": round(
            evidence_score,
            2
        ),

        "escalation_score": round(
            escalation_score,
            2
        ),
    }