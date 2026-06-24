1# 🧙‍♂️ Wizard Shit
2
3**Wizard Shit** is Adam Clark’s adversarial, kernel-to-cloud infosec mesh.  
4Zero-copy eBPF streaming, async agentic arbitration, pattern-matched socket kill, and cryptographic SHA-256 audit chains.
5
6## Features
7
8- eBPF kernel probe and ring buffer telemetry
9- Fast, reliable multi-pattern scans (Aho-Corasick)
10- Process isolation via async PID kill
11- Lock-free Redis RCU for tracking and audit
12- API for real-time introspection
13
14## Quickstart
15
161. Clone and setup your env:
git clone https://github.com/savageAZfck/wizard-shit.git cd wizard-shit python3 -m venv .venv source .venv/bin/activate pip install -r requirements.txt
1
22. Start Redis and ensure you have kernel module support (`sudo` is required)
3
43. Run the API:
uvicorn wizard_shit:app --reload
1
2## License
3
4Proprietary – all rights reserved.  
5See LICENSE for terms.
6
7## Author
8
9Adam Clark  
10[savagetism@icloud.com](mailto:savagetism@icloud.com)
