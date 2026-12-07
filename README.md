# APIOT

**Autonomous Purple-teaming for Industrial OT**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?logo=kalilinux&logoColor=white)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

Research artifact accompanying the manuscript submitted to *Computers & Security*.

## Architecture

<p align="center">
  <img src="docs/architecture.png" alt="APIOT architecture: the Agent Brain and Overseer drive a discover, exploit, patch, verify mission cycle against the QEMU IoT virtual lab, over a read-only REST status channel and raw packet injection." width="100%">
</p>

<sub>The Agent Brain plans over protocol primitives; the Overseer governs each step through a <b>fast path</b> (repetition, crash, and stall guards) and a <b>thinking path</b> (strategy refresh, phase steering, directive generation). APIOT reads lab state over a read-only REST status channel and acts through raw packet injection and host <code>iptables</code>. Mission cycle: <b>discover → exploit → patch → verify</b>.</sub>

## Artifact contents

The paper’s artifact release is organised under [`artifact/`](artifact/README.md):

- APIOT source (`core/`, `toolkit/`, `scripts/`, `tests/`)
- IoT Virtual Lab configuration (`artifact/iot-virtual-lab/`)
- Prompt definitions (`artifact/prompts/`)
- JSON tool schemas — 21 tools (`artifact/schemas/`)
- Analysis scripts (`scripts/analysis/`)
- Sanitized run summaries with token-use logs (`artifact/sanitized-runs/`)

Paper ↔ source map: [`ARTIFACT.md`](ARTIFACT.md)

Full IoT Virtual Lab repository: https://github.com/Adelsamir01/iot_vlab  
Matched revision: `0bb2d40`

## Licence

MIT — see [LICENSE](LICENSE).
