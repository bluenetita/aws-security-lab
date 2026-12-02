# Wazuh integration status

A dedicated AWS EC2 instance was allocated to Wazuh, but **no Wazuh-to-BlueGuard data ingestion or detection correlation has been validated in this project**.

This directory does not contain working deployment artifacts for an integrated Wazuh Manager. Previous experiments in other laboratory environments are outside the scope of this repository; they are not automatically reusable in AWS.

Future work: secure ingestion of Wazuh events, explicit parsing/detection rules, evidence-based Zeek/endpoint correlation, tenant separation and production retention policies. Avoid presenting synthetic dashboard alerts as Wazuh detections.

The 2 December 2026 M5.1 owner-approved design direction prioritizes an
independent Source Connector reading one named Wazuh Manager alert stream
forward from an explicit activation boundary. Wazuh alert generation and its
Filebeat pipeline must remain intact. Manager stream schema, rotation,
segment continuity, retention and least-privilege readability require
focused feasibility evidence before implementation. This directory contains
no connector, admitted stream contract or live integration. The prior Indexer
experiments remain historical evidence, not proof of stream completeness.
See [decisions](../../docs/decisions.md) and [project state](../../docs/PROJECT_STATE.md).
