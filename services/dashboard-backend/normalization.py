"""Security Event Normalization Module for SecureCloud AI.

Normalizes heterogenous security telemetry from AWS CloudTrail, Amazon GuardDuty,
and the SecureCloud ML anomaly detection service into a unified, validated schema.
Preserves original raw payloads while providing consistent entity attributes
and ISO 8601 UTC timestamps for downstream correlation and attack storytelling.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field, field_validator


class EventSeverity(str, Enum):
    INFORMATIONAL = "INFORMATIONAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class NormalizedSecurityEvent(BaseModel):
    """Common normalized security event representation."""

    event_id: str = Field(description="Unique identifier for the security event")
    timestamp: str = Field(description="ISO 8601 UTC timestamp ending in Z")
    source: str = Field(description="Normalized telemetry source: CloudTrail, GuardDuty, MLService, etc.")
    event_name: str = Field(description="Specific action, finding type, or anomaly label")
    user_identity: Optional[str] = Field(default="unknown", description="IAM user ARN, username, or principal")
    source_ip: Optional[str] = Field(default="unknown", description="Originating IPv4/IPv6 address or service")
    resource: Optional[str] = Field(default="unknown", description="Target resource, instance ID, ARN, or service")
    severity: str = Field(default="LOW", description="Normalized severity level")
    description: str = Field(default="", description="Human-readable event summary or alert description")
    raw: Dict[str, Any] = Field(default_factory=dict, description="Original raw event payload preserved intact")
    mitre_tactic: Optional[str] = Field(default=None, description="Mapped MITRE ATT&CK tactic if applicable")
    mitre_technique: Optional[str] = Field(default=None, description="Mapped MITRE ATT&CK technique ID if applicable")

    @field_validator("severity", mode="before")
    @classmethod
    def validate_severity(cls, v: Any) -> str:
        if isinstance(v, (int, float)):
            # GuardDuty numeric severity mapping (0.1 - 10.0)
            if v >= 8.5:
                return EventSeverity.CRITICAL.value
            if v >= 7.0:
                return EventSeverity.HIGH.value
            if v >= 4.0:
                return EventSeverity.MEDIUM.value
            if v > 0.0:
                return EventSeverity.LOW.value
            return EventSeverity.INFORMATIONAL.value
        s = str(v).upper() if v else "LOW"
        if s in EventSeverity.__members__:
            return EventSeverity[s].value
        return EventSeverity.LOW.value

    def to_dict(self, include_raw: bool = True) -> Dict[str, Any]:
        """Convert normalized event to serializable dictionary."""
        d = {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "source": self.source,
            "event_name": self.event_name,
            "user_identity": self.user_identity or "unknown",
            "source_ip": self.source_ip or "unknown",
            "resource": self.resource or "unknown",
            "severity": self.severity,
            "description": self.description,
        }
        if self.mitre_tactic:
            d["mitre_tactic"] = self.mitre_tactic
        if self.mitre_technique:
            d["mitre_technique"] = self.mitre_technique
        if include_raw:
            d["raw"] = self.raw
        return d


class EventNormalizer:
    """Parses and normalizes security events across CloudTrail, GuardDuty, and ML Service."""

    # MITRE ATT&CK Cloud Matrix heuristics
    MITRE_RULES: Dict[str, Dict[str, str]] = {
        "AttachUserPolicy": {"tactic": "Privilege Escalation", "technique": "T1098"},
        "AttachRolePolicy": {"tactic": "Privilege Escalation", "technique": "T1098"},
        "PutUserPolicy": {"tactic": "Privilege Escalation", "technique": "T1098"},
        "PutRolePolicy": {"tactic": "Privilege Escalation", "technique": "T1098"},
        "CreateAccessKey": {"tactic": "Persistence", "technique": "T1098.001"},
        "CreateLoginProfile": {"tactic": "Persistence", "technique": "T1098.001"},
        "CreateUser": {"tactic": "Persistence", "technique": "T1136.003"},
        "AuthorizeSecurityGroupIngress": {"tactic": "Defense Evasion", "technique": "T1562.001"},
        "RevokeSecurityGroupIngress": {"tactic": "Defense Evasion", "technique": "T1562.001"},
        "DeleteSecurityGroup": {"tactic": "Defense Evasion", "technique": "T1562.001"},
        "StopLogging": {"tactic": "Defense Evasion", "technique": "T1562.008"},
        "DeleteTrail": {"tactic": "Defense Evasion", "technique": "T1562.008"},
        "DescribeInstances": {"tactic": "Discovery", "technique": "T1526"},
        "DescribeSecurityGroups": {"tactic": "Discovery", "technique": "T1526"},
        "GetCallerIdentity": {"tactic": "Discovery", "technique": "T1087.004"},
        "ListBuckets": {"tactic": "Discovery", "technique": "T1619"},
        "GetObject": {"tactic": "Collection", "technique": "T1530"},
    }

    # GuardDuty MITRE tactic hints based on prefix
    GD_TACTIC_PREFIXES: Dict[str, str] = {
        "Recon": "Reconnaissance",
        "UnauthorizedAccess": "Initial Access",
        "Backdoor": "Command and Control",
        "CryptoCurrency": "Impact",
        "Trojan": "Command and Control",
        "Impact": "Impact",
        "Exfiltration": "Exfiltration",
        "PrivilegeEscalation": "Privilege Escalation",
        "DefenseEvasion": "Defense Evasion",
    }

    @classmethod
    def map_severity(cls, v: Any) -> str:
        """Map severity value (numeric, string, or None) to standard severity string."""
        return NormalizedSecurityEvent.validate_severity(v)

    @classmethod
    def parse_timestamp_utc(cls, val: Any) -> str:

        """Robustly parse any timestamp representation into ISO 8601 UTC with Z suffix."""
        if val is None or val == "":
            return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        if isinstance(val, datetime):
            if val.tzinfo is None:
                val = val.replace(tzinfo=timezone.utc)
            return val.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        if isinstance(val, (int, float)):
            # Distinguish milliseconds vs seconds
            sec = val / 1000.0 if val > 1e11 else float(val)
            return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        s = str(val).strip()
        try:
            # Handle ISO formats with or without Z / offsets
            clean_s = s.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            # Fallback for alternative formats
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
                try:
                    dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
                    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                except ValueError:
                    pass
            # Final safe fallback
            return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @classmethod
    def generate_event_id(cls, raw: Dict[str, Any], prefix: str = "EVT") -> str:
        """Maintain or synthesize a unique, deterministic event ID."""
        for key in ("event_id", "id", "eventId", "findingId", "finding_id"):
            val = raw.get(key)
            if val and str(val).strip():
                s = str(val).strip()
                if not s.startswith(prefix) and len(s) < 24 and not "-" in s:
                    return f"{prefix}-{s}"
                return s

        # Derive deterministic short ID from timestamp + event_name + source if present
        payload_sig = json.dumps(
            {k: raw.get(k) for k in ("time", "timestamp", "source", "event_name", "eventName")},
            sort_keys=True,
            default=str,
        )
        short_hash = hashlib.sha256(payload_sig.encode()).hexdigest()[:10]
        return f"{prefix}-{short_hash}"

    @classmethod
    def normalize_cloudtrail(cls, raw: Dict[str, Any]) -> NormalizedSecurityEvent:
        """Normalize AWS CloudTrail event or EventBridge CloudTrail record."""
        detail = raw.get("detail", {}) if isinstance(raw.get("detail"), dict) else {}

        event_name = (
            raw.get("event_name")
            or raw.get("eventName")
            or detail.get("eventName")
            or "UnknownCloudTrailEvent"
        )
        t_raw = raw.get("time") or raw.get("timestamp") or detail.get("eventTime")
        timestamp = cls.parse_timestamp_utc(t_raw)
        event_id = cls.generate_event_id(raw, prefix="EVT-CT")

        # Identity resolution
        user_identity = "unknown"
        uid_obj = detail.get("userIdentity") or raw.get("user_identity")
        if isinstance(uid_obj, dict):
            user_identity = (
                uid_obj.get("userName")
                or uid_obj.get("arn")
                or uid_obj.get("principalId")
                or "unknown"
            )
        elif uid_obj:
            user_identity = str(uid_obj)
        elif detail.get("requestParameters", {}).get("userName"):
            user_identity = str(detail["requestParameters"]["userName"])

        # Source IP resolution
        source_ip = (
            raw.get("source_ip")
            or detail.get("sourceIPAddress")
            or raw.get("sourceIPAddress")
            or "unknown"
        )

        # Resource resolution
        resource = "unknown"
        req_params = detail.get("requestParameters") or {}
        if isinstance(req_params, dict):
            resource = (
                req_params.get("policyArn")
                or req_params.get("groupId")
                or req_params.get("groupName")
                or req_params.get("instanceId")
                or req_params.get("bucketName")
                or raw.get("resource")
            )
        if not resource or resource == "unknown":
            ev_source = detail.get("eventSource") or raw.get("source") or ""
            if "iam" in ev_source.lower():
                resource = "IAM"
            elif "ec2" in ev_source.lower():
                resource = "EC2"
            elif "s3" in ev_source.lower():
                resource = "S3"
            else:
                resource = ev_source or "AWS::Service"

        # Severity assessment
        severity_in = raw.get("severity")
        if severity_in is not None and severity_in != "":
            severity = cls.map_severity(severity_in)
        else:
            # Heuristic severity for CloudTrail actions
            if event_name in {"AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy", "CreateAccessKey"}:
                severity = EventSeverity.HIGH.value
            elif event_name in {"AuthorizeSecurityGroupIngress", "DeleteSecurityGroup", "StopLogging", "DeleteTrail"}:
                severity = EventSeverity.HIGH.value
            elif event_name.startswith("Delete") or event_name.startswith("Revoke"):
                severity = EventSeverity.MEDIUM.value
            elif event_name.startswith("Create") or event_name.startswith("Put") or event_name.startswith("Update"):
                severity = EventSeverity.LOW.value
            else:
                severity = EventSeverity.INFORMATIONAL.value

        # MITRE ATT&CK mapping
        rule_meta = cls.MITRE_RULES.get(event_name, {})
        mitre_tactic = rule_meta.get("tactic")
        mitre_technique = rule_meta.get("technique")

        # Description
        desc = raw.get("description") or ""
        if not desc:
            if mitre_tactic:
                desc = f"{mitre_tactic}: {event_name} called by {user_identity}"
            else:
                desc = f"CloudTrail API action: {event_name}"

        return NormalizedSecurityEvent(
            event_id=event_id,
            timestamp=timestamp,
            source="CloudTrail",
            event_name=event_name,
            user_identity=user_identity,
            source_ip=source_ip,
            resource=resource,
            severity=severity,
            description=desc,
            raw=raw,
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique,
        )

    @classmethod
    def normalize_guardduty(cls, raw: Dict[str, Any]) -> NormalizedSecurityEvent:
        """Normalize Amazon GuardDuty finding."""
        detail = raw.get("detail", {}) if isinstance(raw.get("detail"), dict) else {}

        # Finding title / type
        finding_type = (
            detail.get("type")
            or raw.get("type")
            or raw.get("event_name")
            or raw.get("findingType")
            or "GuardDuty Finding"
        )
        t_raw = (
            raw.get("time")
            or raw.get("timestamp")
            or detail.get("updatedAt")
            or detail.get("createdAt")
        )
        timestamp = cls.parse_timestamp_utc(t_raw)
        event_id = cls.generate_event_id(raw, prefix="EVT-GD")

        # Severity
        sev_raw = raw.get("severity")
        if sev_raw is None:
            sev_raw = detail.get("severity", 4.0)
        severity = cls.map_severity(sev_raw)

        # Resource resolution
        resource = "unknown"
        res_obj = detail.get("resource", {})
        if isinstance(res_obj, dict):
            res_type = res_obj.get("resourceType")
            if res_type == "Instance":
                resource = res_obj.get("instanceDetails", {}).get("instanceId", "EC2:Instance")
            elif res_type == "AccessKey":
                resource = res_obj.get("accessKeyDetails", {}).get("accessKeyId", "IAM:AccessKey")
            elif res_type == "S3Bucket":
                buckets = res_obj.get("s3BucketDetails", [])
                resource = buckets[0].get("name", "S3:Bucket") if buckets else "S3:Bucket"
            else:
                resource = raw.get("resource") or res_type or "AWS:Resource"
        elif raw.get("resource"):
            resource = str(raw["resource"])

        # Identity resolution
        user_identity = "unknown"
        if isinstance(res_obj, dict):
            user_identity = res_obj.get("accessKeyDetails", {}).get("userName") or "unknown"
        if user_identity == "unknown" and raw.get("user_identity"):
            user_identity = str(raw["user_identity"])

        # Source IP extraction
        source_ip = "unknown"
        service = detail.get("service", {})
        if isinstance(service, dict):
            action = service.get("action", {})
            net_act = action.get("networkConnectionAction", {})
            remote_ip = net_act.get("remoteIpDetails", {}).get("ipAddressV4")
            if remote_ip:
                source_ip = remote_ip
            else:
                port_act = action.get("portProbeAction", {})
                probes = port_act.get("portProbeDetails", [])
                if probes and isinstance(probes, list):
                    source_ip = probes[0].get("remoteIpDetails", {}).get("ipAddressV4", "unknown")
        if source_ip == "unknown" and raw.get("source_ip"):
            source_ip = str(raw["source_ip"])

        # MITRE Tactic mapping from GuardDuty finding prefix
        mitre_tactic = "Suspicious Activity"
        prefix = finding_type.split(":")[0] if ":" in finding_type else finding_type
        for prefix_key, tactic_name in cls.GD_TACTIC_PREFIXES.items():
            if prefix_key.lower() in prefix.lower():
                mitre_tactic = tactic_name
                break

        # Description
        desc = (
            detail.get("description")
            or detail.get("title")
            or raw.get("description")
            or f"GuardDuty detected {finding_type}"
        )

        return NormalizedSecurityEvent(
            event_id=event_id,
            timestamp=timestamp,
            source="GuardDuty",
            event_name=finding_type,
            user_identity=user_identity,
            source_ip=source_ip,
            resource=resource,
            severity=severity,
            description=desc,
            raw=raw,
            mitre_tactic=mitre_tactic,
            mitre_technique="T1071",
        )

    @classmethod
    def normalize_ml_anomaly(cls, raw: Dict[str, Any]) -> NormalizedSecurityEvent:
        """Normalize ML inference anomaly score / behavioral window output."""
        t_raw = raw.get("window_start") or raw.get("timestamp") or raw.get("time")
        timestamp = cls.parse_timestamp_utc(t_raw)
        event_id = cls.generate_event_id(raw, prefix="EVT-ML")

        score = float(raw.get("anomaly_score") or (raw.get("raw", {}).get("anomaly_score") if isinstance(raw.get("raw"), dict) else 0.0) or 0.0)
        risk = float(raw.get("risk") or (raw.get("raw", {}).get("risk") if isinstance(raw.get("raw"), dict) else 0.0) or 0.0)
        reasons: List[str] = raw.get("reasons") or (raw.get("raw", {}).get("reasons") if isinstance(raw.get("raw"), dict) else []) or []

        # Map risk or preserve existing severity
        if raw.get("severity"):
            severity = cls.map_severity(raw["severity"])
        elif risk >= 0.85:
            severity = EventSeverity.CRITICAL.value
        elif risk >= 0.70:
            severity = EventSeverity.HIGH.value
        elif risk >= 0.50:
            severity = EventSeverity.MEDIUM.value
        else:
            severity = EventSeverity.LOW.value

        reasons_text = "; ".join(reasons) if reasons else "Behavioral deviation from baseline"
        desc = f"ML behavioral anomaly detected (risk={risk:.2f}, score={score:.4f}): {reasons_text}"

        user_identity = raw.get("user_identity") or "system"
        source_ip = raw.get("source_ip") or "internal"
        resource = raw.get("resource") or "BehavioralWindow"

        return NormalizedSecurityEvent(
            event_id=event_id,
            timestamp=timestamp,
            source="MLService",
            event_name="BehavioralAnomaly",
            user_identity=user_identity,
            source_ip=source_ip,
            resource=resource,
            severity=severity,
            description=desc,
            raw=raw,
            mitre_tactic="Anomaly Detection",
            mitre_technique=None,
        )

    @classmethod
    def normalize_generic(cls, raw: Dict[str, Any]) -> NormalizedSecurityEvent:
        """Graceful generic fallback normalizer."""
        t_raw = raw.get("timestamp") or raw.get("time") or raw.get("date")
        timestamp = cls.parse_timestamp_utc(t_raw)
        event_id = cls.generate_event_id(raw, prefix="EVT")

        source = str(raw.get("source") or "SecurityEvent")
        event_name = str(raw.get("event_name") or raw.get("type") or raw.get("action") or "UnknownEvent")
        user_identity = str(raw.get("user_identity") or raw.get("user") or "unknown")
        source_ip = str(raw.get("source_ip") or raw.get("ip") or "unknown")
        resource = str(raw.get("resource") or raw.get("target") or "unknown")
        severity = cls.map_severity(raw.get("severity", "LOW"))
        desc = str(raw.get("description") or f"{source} event: {event_name}")

        return NormalizedSecurityEvent(
            event_id=event_id,
            timestamp=timestamp,
            source=source,
            event_name=event_name,
            user_identity=user_identity,
            source_ip=source_ip,
            resource=resource,
            severity=severity,
            description=desc,
            raw=raw,
            mitre_tactic=raw.get("mitre_tactic"),
            mitre_technique=raw.get("mitre_technique"),
        )

    @classmethod
    def normalize(cls, event: Union[Dict[str, Any], NormalizedSecurityEvent]) -> NormalizedSecurityEvent:
        """Main dispatcher: inspects the event payload and returns a validated NormalizedSecurityEvent."""
        if isinstance(event, NormalizedSecurityEvent):
            return event

        if not isinstance(event, dict):
            try:
                event = dict(event)
            except Exception:
                event = {"raw_payload": str(event)}

        # If re-normalizing a serialized event, preserve inner raw and detail
        if "raw" in event and isinstance(event["raw"], dict) and event["raw"]:
            preserved_raw = event["raw"]
            if "detail" in preserved_raw and "detail" not in event:
                event = dict(event)
                event["detail"] = preserved_raw["detail"]

        source_field = str(event.get("source") or "").lower()
        detail_type = str(event.get("detail-type") or event.get("type") or "").lower()

        # GuardDuty detection
        if (
            "guardduty" in source_field
            or "guardduty" in detail_type
            or "finding" in detail_type
            or "findingType" in event
        ):
            return cls.normalize_guardduty(event)

        # ML Anomaly detection
        if (
            "ml" in source_field
            or "anomaly" in source_field
            or "anomaly_score" in event
            or ("is_anomaly" in event and event.get("is_anomaly") is True)
        ):
            return cls.normalize_ml_anomaly(event)

        # CloudTrail detection
        if (
            "cloudtrail" in detail_type
            or "aws.ec2" in source_field
            or "aws.iam" in source_field
            or "aws.s3" in source_field
            or "cloudtrail" in source_field
            or "userIdentity" in event.get("detail", {})
            or "eventName" in event.get("detail", {})
            or "event_name" in event
        ):
            return cls.normalize_cloudtrail(event)

        return cls.normalize_generic(event)

    @classmethod
    def normalize_batch(cls, events: List[Any]) -> List[NormalizedSecurityEvent]:
        """Safely normalize a list of heterogeneous security events."""
        results: List[NormalizedSecurityEvent] = []
        for e in events:
            try:
                results.append(cls.normalize(e))
            except Exception as err:
                # Fallback to generic rather than dropping telemetry
                safe_fallback = cls.normalize_generic({
                    "source": "CorruptedEvent",
                    "description": f"Failed to normalize event: {err}",
                    "raw": e if isinstance(e, dict) else {"error_payload": str(e)},
                })
                results.append(safe_fallback)
        return results
