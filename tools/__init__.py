"""Detection-engineering tooling for the Microsoft Sentinel rule repository.

Modules:
    validate_rules   - schema validation for analytics / hunting YAML
    kql_lint         - lightweight static checks on KQL and scheduling
    attack_coverage  - ATT&CK matrix + Navigator layer generation
    yaml_to_arm      - converts rule YAML into ARM alertRules resources
    simulate         - tiny KQL-subset evaluator for a handful of rules
"""
