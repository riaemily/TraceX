from __future__ import annotations

from collections import defaultdict


class TraceXEventCorrelationEngine:
    """
    TraceX Event Correlation Engine.

    Correlates detected attack events using the network-flow
    features stored in DetectionResult.flow_features.

    Important design rules:
        1. Events must have the same attack type.
        2. Multiple network-flow similarities must support correlation.
        3. Correlation IDs must be deterministic.
        4. Feature extraction must happen only once per event.
    """

    TIME_WINDOW_SECONDS = 60

    MIN_CORRELATION_SCORE = 3

    def __init__(self):
        pass

    # ============================================================
    # BASIC HELPERS
    # ============================================================

    @staticmethod
    def _safe_float(value):
        try:
            if value is None:
                return None

            value = float(value)

            if value != value:
                return None

            return value

        except (TypeError, ValueError):
            return None

    @staticmethod
    def _safe_int(value):
        value = TraceXEventCorrelationEngine._safe_float(value)

        if value is None:
            return None

        return int(value)

    @staticmethod
    def _get_feature(features, name, default=None):
        """
        Retrieve a feature using exact or case-insensitive matching.
        """

        if not features:
            return default

        if name in features:
            return features[name]

        target = name.lower()

        for key, value in features.items():

            if str(key).lower() == target:
                return value

        return default

    # ============================================================
    # FEATURE EXTRACTION
    # ============================================================

    def extract_network_features(self, result):
        """
        Extract only the network-flow features required
        by the correlation engine.

        This is intentionally performed once per result.
        """

        features = result.flow_features or {}

        return {
            "destination_port": self._safe_int(
                self._get_feature(
                    features,
                    "Destination Port"
                )
            ),

            "flow_duration": self._safe_float(
                self._get_feature(
                    features,
                    "Flow Duration"
                )
            ),

            "flow_iat_mean": self._safe_float(
                self._get_feature(
                    features,
                    "Flow IAT Mean"
                )
            ),

            "flow_iat_std": self._safe_float(
                self._get_feature(
                    features,
                    "Flow IAT Std"
                )
            ),

            "flow_iat_min": self._safe_float(
                self._get_feature(
                    features,
                    "Flow IAT Min"
                )
            ),

            "flow_iat_max": self._safe_float(
                self._get_feature(
                    features,
                    "Flow IAT Max"
                )
            ),

            "flow_packets_per_sec": self._safe_float(
                self._get_feature(
                    features,
                    "Flow Packets/s"
                )
            ),

            "flow_bytes_per_sec": self._safe_float(
                self._get_feature(
                    features,
                    "Flow Bytes/s"
                )
            ),

            "subflow_fwd_bytes": self._safe_float(
                self._get_feature(
                    features,
                    "Subflow Fwd Bytes"
                )
            ),

            "subflow_bwd_bytes": self._safe_float(
                self._get_feature(
                    features,
                    "Subflow Bwd Bytes"
                )
            ),

            "attack_type": result.final_prediction,

            "risk_score": (
                self._safe_float(
                    result.risk_score
                ) or 0.0
            ),

            "risk_level": result.risk_level,

            "detection_timestamp": (
                result.detection_timestamp
            ),
        }

    # ============================================================
    # NUMERICAL SIMILARITY
    # ============================================================

    @staticmethod
    def _relative_similarity(
        value1,
        value2,
        tolerance=0.30
    ):
        """
        Returns True when two numerical values
        are reasonably close.

        Example:

            100 and 110  -> similar
            100 and 5000 -> not similar
        """

        if value1 is None or value2 is None:
            return False

        denominator = max(
            abs(value1),
            abs(value2),
            1.0
        )

        difference = (
            abs(value1 - value2)
            / denominator
        )

        return difference <= tolerance

    # ============================================================
    # CORRELATION SCORE
    # ============================================================

    def calculate_correlation_score(
        self,
        event1,
        event2
    ):
        """
        Public compatibility method.

        Calculates correlation using two DetectionResult objects.
        """

        features1 = self.extract_network_features(
            event1
        )

        features2 = self.extract_network_features(
            event2
        )

        return self._calculate_score_from_features(
            features1,
            features2
        )

    # ============================================================
    # FAST CORRELATION SCORE
    # ============================================================

    def _calculate_score_from_features(
        self,
        f1,
        f2
    ):
        """
        Calculate correlation score using already extracted
        feature dictionaries.

        This avoids repeatedly reading the JSONField and
        repeatedly performing case-insensitive feature searches.
        """

        score = 0

        reasons = []

        # --------------------------------------------------------
        # SAME ATTACK TYPE
        # --------------------------------------------------------

        if (
            f1["attack_type"]
            and f2["attack_type"]
            and f1["attack_type"]
            == f2["attack_type"]
        ):
            score += 1

            reasons.append(
                "same_attack_type"
            )

        # --------------------------------------------------------
        # SAME DESTINATION PORT
        # --------------------------------------------------------

        if (
            f1["destination_port"]
            is not None
            and
            f2["destination_port"]
            is not None
            and
            f1["destination_port"]
            ==
            f2["destination_port"]
        ):
            score += 2

            reasons.append(
                "same_destination_port:"
                f"{f1['destination_port']}"
            )

        # --------------------------------------------------------
        # SIMILAR FLOW DURATION
        # --------------------------------------------------------

        if self._relative_similarity(
            f1["flow_duration"],
            f2["flow_duration"],
            tolerance=0.35
        ):
            score += 1

            reasons.append(
                "similar_flow_duration"
            )

        # --------------------------------------------------------
        # SIMILAR FLOW IAT
        # --------------------------------------------------------

        if self._relative_similarity(
            f1["flow_iat_mean"],
            f2["flow_iat_mean"],
            tolerance=0.40
        ):
            score += 1

            reasons.append(
                "similar_flow_iat"
            )

        # --------------------------------------------------------
        # SIMILAR PACKET RATE
        # --------------------------------------------------------

        if self._relative_similarity(
            f1["flow_packets_per_sec"],
            f2["flow_packets_per_sec"],
            tolerance=0.40
        ):
            score += 1

            reasons.append(
                "similar_packet_rate"
            )

        # --------------------------------------------------------
        # SIMILAR BYTE RATE
        # --------------------------------------------------------

        if self._relative_similarity(
            f1["flow_bytes_per_sec"],
            f2["flow_bytes_per_sec"],
            tolerance=0.40
        ):
            score += 1

            reasons.append(
                "similar_byte_rate"
            )

        # --------------------------------------------------------
        # SIMILAR FORWARD BYTES
        # --------------------------------------------------------

        if self._relative_similarity(
            f1["subflow_fwd_bytes"],
            f2["subflow_fwd_bytes"],
            tolerance=0.40
        ):
            score += 1

            reasons.append(
                "similar_forward_bytes"
            )

        # --------------------------------------------------------
        # SIMILAR BACKWARD BYTES
        # --------------------------------------------------------

        if self._relative_similarity(
            f1["subflow_bwd_bytes"],
            f2["subflow_bwd_bytes"],
            tolerance=0.40
        ):
            score += 1

            reasons.append(
                "similar_backward_bytes"
            )

        # --------------------------------------------------------
        # CLOSE DETECTION TIME
        # --------------------------------------------------------

        t1 = f1["detection_timestamp"]
        t2 = f2["detection_timestamp"]

        if t1 and t2:

            try:

                difference = abs(
                    (
                        t1 - t2
                    ).total_seconds()
                )

                if (
                    difference
                    <= self.TIME_WINDOW_SECONDS
                ):

                    score += 1

                    reasons.append(
                        "close_in_time:"
                        f"{round(difference, 2)}s"
                    )

            except Exception:
                pass

        return score, reasons

    # ============================================================
    # CORRELATE EVENTS
    # ============================================================

    def correlate_results(self, results):
        """
        Build correlation groups.

        Optimizations:

            - Extract features once.
            - Group events by attack type.
            - Do not compare different attack types.
            - Use deterministic event ordering.
            - Use deterministic correlation IDs.
        """

        if not results:
            return []

        results = list(results)

        # --------------------------------------------------------
        # STEP 1
        # Extract features ONCE.
        # --------------------------------------------------------

        feature_map = {}

        for result in results:

            feature_map[result.id] = (
                self.extract_network_features(
                    result
                )
            )

        # --------------------------------------------------------
        # STEP 2
        # Group events by attack type.
        #
        # Different attack types are intentionally kept
        # separate.
        # --------------------------------------------------------

        attack_type_groups = defaultdict(list)

        for result in results:

            attack_type = (
                feature_map[result.id][
                    "attack_type"
                ]
            )

            if not attack_type:
                continue

            attack_type_groups[
                attack_type
            ].append(result)

        # --------------------------------------------------------
        # STEP 3
        # Build graph.
        # --------------------------------------------------------

        graph = defaultdict(set)

        pair_reasons = {}

        for attack_type in sorted(
            attack_type_groups.keys()
        ):

            group_results = sorted(
                attack_type_groups[
                    attack_type
                ],
                key=lambda result: result.id
            )

            group_size = len(
                group_results
            )

            # ----------------------------------------------------
            # Compare only events belonging to the same
            # attack type.
            # ----------------------------------------------------

            for i in range(
                group_size
            ):

                event1 = group_results[i]

                features1 = feature_map[
                    event1.id
                ]

                for j in range(
                    i + 1,
                    group_size
                ):

                    event2 = group_results[j]

                    features2 = feature_map[
                        event2.id
                    ]

                    score, reasons = (
                        self._calculate_score_from_features(
                            features1,
                            features2
                        )
                    )

                    if (
                        score
                        >= self.MIN_CORRELATION_SCORE
                    ):

                        graph[
                            event1.id
                        ].add(
                            event2.id
                        )

                        graph[
                            event2.id
                        ].add(
                            event1.id
                        )

                        pair_key = tuple(
                            sorted(
                                [
                                    event1.id,
                                    event2.id
                                ]
                            )
                        )

                        pair_reasons[
                            pair_key
                        ] = {
                            "score": score,
                            "reasons": reasons,
                        }

        # --------------------------------------------------------
        # STEP 4
        # Find connected components.
        # --------------------------------------------------------

        visited = set()

        groups = []

        result_map = {
            result.id: result
            for result in results
        }

        for result in sorted(
            results,
            key=lambda result: result.id
        ):

            result_id = result.id

            if result_id in visited:
                continue

            if result_id not in graph:
                continue

            stack = [
                result_id
            ]

            component = []

            while stack:

                current_id = (
                    stack.pop()
                )

                if current_id in visited:
                    continue

                visited.add(
                    current_id
                )

                component.append(
                    current_id
                )

                for neighbour in sorted(
                    graph[current_id],
                    reverse=True
                ):

                    if neighbour not in visited:
                        stack.append(
                            neighbour
                        )

            if len(component) < 2:
                continue

            component_results = [
                result_map[event_id]
                for event_id in component
            ]

            groups.append(
                self.build_correlation_group(
                    component_results,
                    pair_reasons,
                )
            )

        # --------------------------------------------------------
        # STEP 5
        # Strongest groups first.
        # --------------------------------------------------------

        groups.sort(
            key=lambda group: (
                group[
                    "maximum_risk_score"
                ],
                group[
                    "event_count"
                ],
                group[
                    "correlation_id"
                ],
            ),
            reverse=True
        )

        return groups

    # ============================================================
    # BUILD GROUP
    # ============================================================

    def build_correlation_group(
        self,
        results,
        pair_reasons
    ):
        """
        Build the final API representation for
        one correlation group.
        """

        # --------------------------------------------------------
        # Deterministic ordering.
        # --------------------------------------------------------

        results = sorted(
            results,
            key=lambda result: (
                result.detection_timestamp
                or result.created_at,
                result.id
            )
        )

        event_ids = [
            result.id
            for result in results
        ]

        # --------------------------------------------------------
        # ATTACK TYPES
        # --------------------------------------------------------

        attack_types = sorted(
            {
                result.final_prediction
                for result in results
                if result.final_prediction
            }
        )

        # --------------------------------------------------------
        # RISK
        # --------------------------------------------------------

        risk_scores = [
            float(
                result.risk_score or 0.0
            )
            for result in results
        ]

        risk_levels = [
            result.risk_level
            for result in results
            if result.risk_level
        ]

        # --------------------------------------------------------
        # NETWORK INFORMATION
        # --------------------------------------------------------

        source_ips = []

        destination_ips = []

        destination_ports = []

        protocols = []

        for result in results:

            features = (
                result.flow_features
                or {}
            )

            source_ip = self._get_feature(
                features,
                "Source IP"
            )

            destination_ip = (
                self._get_feature(
                    features,
                    "Destination IP"
                )
            )

            destination_port = (
                self._get_feature(
                    features,
                    "Destination Port"
                )
            )

            protocol = self._get_feature(
                features,
                "Protocol"
            )

            if source_ip is not None:

                source_ips.append(
                    str(source_ip)
                )

            if destination_ip is not None:

                destination_ips.append(
                    str(destination_ip)
                )

            if destination_port is not None:

                try:

                    destination_ports.append(
                        int(
                            float(
                                destination_port
                            )
                        )
                    )

                except (
                    TypeError,
                    ValueError
                ):
                    pass

            if protocol is not None:

                protocols.append(
                    str(protocol)
                )

        # --------------------------------------------------------
        # CORRELATION REASONS
        #
        # Only inspect stored graph edges rather than
        # rechecking every possible pair.
        # --------------------------------------------------------

        correlation_reasons = set()

        component_ids = set(
            event_ids
        )

        for pair, data in (
            pair_reasons.items()
        ):

            event1_id = pair[0]

            event2_id = pair[1]

            if (
                event1_id
                in component_ids
                and
                event2_id
                in component_ids
            ):

                for reason in data[
                    "reasons"
                ]:

                    correlation_reasons.add(
                        reason
                    )

        # --------------------------------------------------------
        # ATTACK SEQUENCE
        # --------------------------------------------------------

        attack_sequence = []

        for index, result in enumerate(
            results,
            start=1
        ):

            attack_sequence.append(
                {
                    "sequence": index,

                    "event_id": result.id,

                    "record_id": (
                        result.record_id
                    ),

                    "attack_type": (
                        result.final_prediction
                    ),

                    "risk_score": float(
                        result.risk_score
                        or 0.0
                    ),

                    "risk_level": (
                        result.risk_level
                    ),

                    "timestamp": (
                        result.detection_timestamp.isoformat()
                        if result.detection_timestamp
                        else None
                    ),
                }
            )

        # --------------------------------------------------------
        # RISK LEVEL
        # --------------------------------------------------------

        risk_priority = {
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4,
        }

        highest_risk_level = "LOW"

        for level in risk_levels:

            if (
                risk_priority.get(
                    level,
                    0
                )
                >
                risk_priority.get(
                    highest_risk_level,
                    0
                )
            ):

                highest_risk_level = (
                    level
                )

        # --------------------------------------------------------
        # TIMESTAMPS
        # --------------------------------------------------------

        timestamps = [
            result.detection_timestamp
            for result in results
            if result.detection_timestamp
        ]

        first_seen = None

        last_seen = None

        if timestamps:

            first_seen = (
                min(
                    timestamps
                ).isoformat()
            )

            last_seen = (
                max(
                    timestamps
                ).isoformat()
            )

        # --------------------------------------------------------
        # DETERMINISTIC CORRELATION ID
        # --------------------------------------------------------
        #
        # IMPORTANT:
        # Previously this used results[0].id.
        #
        # Because the connected-component traversal could
        # produce different ordering, the same group could
        # receive different IDs between two API calls.
        #
        # Now we always use the smallest event ID.
        # --------------------------------------------------------

        correlation_id = (
            f"CORR-{min(event_ids)}"
        )

        return {
            "correlation_id": (
                correlation_id
            ),

            "event_count": (
                len(results)
            ),

            "event_ids": (
                event_ids
            ),

            "attack_types": (
                attack_types
            ),

            "highest_risk_level": (
                highest_risk_level
            ),

            "maximum_risk_score": (
                max(risk_scores)
                if risk_scores
                else 0.0
            ),

            "average_risk_score": (
                sum(risk_scores)
                / len(risk_scores)
                if risk_scores
                else 0.0
            ),

            "source_ips": sorted(
                set(source_ips)
            ),

            "destination_ips": sorted(
                set(destination_ips)
            ),

            "destination_ports": sorted(
                set(destination_ports)
            ),

            "protocols": sorted(
                set(protocols)
            ),

            "correlation_reasons": sorted(
                correlation_reasons
            ),

            "first_seen": first_seen,

            "last_seen": last_seen,

            "attack_sequence": (
                attack_sequence
            ),
        }