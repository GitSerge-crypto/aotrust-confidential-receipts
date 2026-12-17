# Disclosure

This repository was created in December 2026 for the BNB Chain Privacy Hackathon (NEAR Intents track, Confidential Intents, Confidential Payments nomination).

- The code in this repository (receipt format implementation, `bundle.py`, `verify.html`, `index.html`, tests and documentation) was written from scratch for this hackathon.
- An AI coding assistant was used during development.
- The AOTrust notary service (PDR issuance and NEAR mainnet anchoring) is existing external infrastructure operated by AOTrust. It is used as an external service in the same way as the 1Click API and public NEAR RPC endpoints.
- The following are not our work and are used as external protocols, services or libraries:
  - 1Click / NEAR Intents quote, swap and status APIs.
  - NEAR mainnet and its public RPC endpoints.
  - The AOTrust notary and transparency log infrastructure.
  - The Ed25519 implementation in `verify.html`, which is `@noble/ed25519` v2.3.0 by Paul Miller, MIT License, embedded inline without modification (only its ES module export line was removed and it is wrapped in a local closure).
  - Python `cryptography`, used only as a development and test dependency for Ed25519 verification.
- The example in `examples/2026-12-17/` contains real mainnet transaction data from a NEAR Intents swap and the corresponding AOTrust notarization and anchor records.
- The claim that the 1Click quote signature does not cover the `confidentiality` field comes from inspecting the published 1Click SDK payload construction (`quote-signature.ts`) and checking the example quote.
- No performance, adoption or security audit claims are made. The code has not been independently audited.
