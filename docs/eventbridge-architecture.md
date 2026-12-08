# Phase 4: EventBridge Architecture

## Objective
Design an event-driven workflow to route security findings
for automated processing and ChatOps notifications.

## Proposed Architecture
Amazon GuardDuty
        |
        v
AWS Security Hub
        |
        v
Amazon EventBridge
        |
        v
AWS Lambda (Python)
        |
        v
Slack ChatOps Notification

## Event Flow
1. GuardDuty detects a potential security threat.
2. Security Hub receives and aggregates the finding.
3. EventBridge matches relevant security findings based
   on configured event rules.
4. EventBridge invokes the Lambda function.
5. Lambda processes the finding and prepares an alert.
6. The alert is intended to be delivered to Slack.

## Security Considerations
- Filter events by severity and finding type.
- Apply least-privilege permissions to event targets.
- Avoid exposing credentials or sensitive information.
- Log processing errors for troubleshooting.
- Validate the workflow with simulated findings.

## Implementation Status
This document describes the proposed architecture.
AWS EventBridge rules and targets have not been deployed.
Testing will initially use local simulations where possible.
