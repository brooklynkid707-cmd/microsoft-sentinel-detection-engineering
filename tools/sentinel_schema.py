"""Shared constants describing the Microsoft Sentinel rule schema.

Values mirror what the Azure-Sentinel GitHub repository and the
``Microsoft.SecurityInsights/alertRules`` ARM resource accept. They are kept
in one place so the validator, linter, converter and coverage generator never
disagree about what "valid" means.
"""

from __future__ import annotations

import re

# ISO 8601 duration as used by Sentinel: PT5M, PT1H, P1D, P14D ...
DURATION_RE = re.compile(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$")
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

SEVERITIES = {"Informational", "Low", "Medium", "High"}
TRIGGER_OPERATORS = {"gt", "lt", "eq", "ne"}
RULE_KINDS = {"Scheduled", "NRT"}

# Tactics as spelled in the Sentinel enum (no spaces).
TACTICS = {
    "Reconnaissance",
    "ResourceDevelopment",
    "InitialAccess",
    "Execution",
    "Persistence",
    "PrivilegeEscalation",
    "DefenseEvasion",
    "CredentialAccess",
    "Discovery",
    "LateralMovement",
    "Collection",
    "CommandAndControl",
    "Exfiltration",
    "Impact",
}

# Enterprise ATT&CK tactic -> display name (used in the coverage matrix).
TACTIC_DISPLAY = {
    "Reconnaissance": "Reconnaissance",
    "ResourceDevelopment": "Resource Development",
    "InitialAccess": "Initial Access",
    "Execution": "Execution",
    "Persistence": "Persistence",
    "PrivilegeEscalation": "Privilege Escalation",
    "DefenseEvasion": "Defense Evasion",
    "CredentialAccess": "Credential Access",
    "Discovery": "Discovery",
    "LateralMovement": "Lateral Movement",
    "Collection": "Collection",
    "CommandAndControl": "Command and Control",
    "Exfiltration": "Exfiltration",
    "Impact": "Impact",
}

# Navigator layer tactic ids (lower-case, hyphenated).
TACTIC_NAVIGATOR_ID = {
    "Reconnaissance": "reconnaissance",
    "ResourceDevelopment": "resource-development",
    "InitialAccess": "initial-access",
    "Execution": "execution",
    "Persistence": "persistence",
    "PrivilegeEscalation": "privilege-escalation",
    "DefenseEvasion": "defense-evasion",
    "CredentialAccess": "credential-access",
    "Discovery": "discovery",
    "LateralMovement": "lateral-movement",
    "Collection": "collection",
    "CommandAndControl": "command-and-control",
    "Exfiltration": "exfiltration",
    "Impact": "impact",
}

# Entity types and the identifiers Sentinel accepts for each.
ENTITY_IDENTIFIERS: dict[str, set[str]] = {
    "Account": {
        "Name", "FullName", "NTDomain", "DnsDomain", "UPNSuffix", "Sid",
        "AadTenantId", "AadUserId", "ObjectGuid", "PUID",
    },
    "Host": {
        "DnsDomain", "NTDomain", "HostName", "FullName", "NetBiosName",
        "AzureID", "OMSAgentID", "OSFamily", "OSVersion",
    },
    "IP": {"Address"},
    "URL": {"Url"},
    "DNS": {"DomainName"},
    "File": {"Directory", "Name"},
    "FileHash": {"Algorithm", "Value"},
    "Process": {"ProcessId", "CommandLine", "ElevationToken", "CreationTimeUtc"},
    "CloudApplication": {"AppId", "Name", "InstanceName"},
    "AzureResource": {"ResourceId"},
    "RegistryKey": {"Hive", "Key"},
    "RegistryValue": {"Name", "Value", "ValueType"},
    "SecurityGroup": {"DistinguishedName", "SID", "ObjectGuid"},
    "Mailbox": {"MailboxPrimaryAddress", "DisplayName", "Upn"},
    "MailCluster": {"NetworkMessageIds", "CountByDeliveryStatus", "CountByThreatType",
                    "CountByProtectionStatus", "Threats", "Query", "QueryTime",
                    "MailCount", "IsVolumeAnomaly", "Source", "ClusterSourceIdentifier",
                    "ClusterSourceType", "ClusterQueryStartTime", "ClusterQueryEndTime",
                    "ClusterGroup"},
    "MailMessage": {"Recipient", "Urls", "Threats", "Sender", "P1Sender",
                    "P1SenderDisplayName", "P1SenderDomain", "SenderIP", "P2Sender",
                    "P2SenderDisplayName", "P2SenderDomain", "ReceivedDate",
                    "NetworkMessageId", "InternetMessageId", "Subject", "BodyFingerprintBin1",
                    "BodyFingerprintBin2", "BodyFingerprintBin3", "BodyFingerprintBin4",
                    "BodyFingerprintBin5", "AntispamDirection", "DeliveryAction",
                    "DeliveryLocation", "Language", "ThreatDetectionMethods"},
    "SubmissionMail": {"NetworkMessageId", "Timestamp", "Recipient", "Sender",
                       "SenderIp", "Subject", "ReportType", "SubmissionId",
                       "SubmissionDate", "Submitter"},
    "Malware": {"Name", "Category"},
}

MAX_ENTITY_MAPPINGS = 10
MAX_IDENTIFIERS_PER_ENTITY = 3

# Sentinel guard-rails on scheduling.
MIN_FREQUENCY_MINUTES = 5
MAX_PERIOD_MINUTES = 14 * 24 * 60

# Data connector ids seen in the Azure-Sentinel repository.
KNOWN_CONNECTORS = {
    "SecurityEvents", "WindowsSecurityEvents", "AzureActiveDirectory",
    "AzureActivity", "Office365", "MicrosoftThreatProtection",
    "MicrosoftDefenderAdvancedThreatProtection", "CEF", "CommonSecurityLog",
    "ThreatIntelligence", "AzureKeyVault", "AzureFirewall", "CiscoASA",
}

REQUIRED_SCHEDULED_FIELDS = [
    "id", "name", "description", "severity", "requiredDataConnectors",
    "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold",
    "tactics", "relevantTechniques", "query", "entityMappings", "version", "kind",
]

REQUIRED_HUNTING_FIELDS = [
    "id", "name", "description", "requiredDataConnectors", "tactics",
    "relevantTechniques", "query", "entityMappings", "version", "kind",
]


def duration_to_minutes(value: str) -> int | None:
    """Convert an ISO 8601 duration such as ``PT1H`` or ``P1D`` to minutes.

    Returns ``None`` when the value does not match the restricted grammar
    Sentinel uses (days, hours and minutes only).
    """
    match = DURATION_RE.match(value or "")
    if not match or value in {"P", "PT"}:
        return None
    days, hours, minutes = (int(x) if x else 0 for x in match.groups())
    return days * 24 * 60 + hours * 60 + minutes
