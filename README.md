# 🧙‍♂️ Wizard Shit

**Wizard Shit** is Adam Clark’s adversarial, kernel-to-cloud infosec mesh.  
Zero-copy eBPF streaming, async agentic arbitration, pattern-matched socket kill, and cryptographic SHA-256 audit chains.

## Features

- eBPF kernel probe and ring buffer telemetry
- Fast, reliable multi-pattern scans (Aho-Corasick)
- Process isolation via async PID kill
- Lock-free Redis RCU for tracking and audit
- API for real-time introspection

## Quickstart

 Clone and setup your env:
git clone https://github.com/savageAZfck/wizard-shit.git cd wizard-shit python3 -m venv .venv source .venv/bin/activate pip install -r requirements.txt
. Start Redis and ensure you have kernel module support (`sudo` is required)

. Run the API:
uvicorn wizard_shit:app --reload

## License

Proprietary – all rights reserved.  
See LICENSE for terms.

## Author
8
9Adam Clark  
10[savagetism@icloud.com](mailto:savagetism@icloud.com)
