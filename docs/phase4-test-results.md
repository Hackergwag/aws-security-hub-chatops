# Phase 4: EventBridge Test Results

A simulated EventBridge security event was created and processed
using the existing Python Lambda handler.

The test returned the expected HIGH severity, SSH brute-force
finding, eu-west-1 region, demo resource ID, and GuardDuty source.

Result: PASS

Note: Testing was performed locally. AWS EventBridge rules and
targets have not been deployed.
