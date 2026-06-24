# wizard_shit.py
# Kernel-to-cloud adversarial AI defense by Adam Clark (savagetism@icloud.com), 2026

import asyncio
import json
import os
import struct
import signal
import hashlib
from datetime import datetime

import psutil
from fastapi import FastAPI
import redis.asyncio as redis

# For Aho-Corasick pattern search
import ahocorasick

# For eBPF probe integration
from bcc import BPF, RingBuffer

EBPF_SOURCE_CODE = r"""
#include <uapi/linux/ptrace.h>
#include <linux/tcp.h>
#include <linux/types.h>
#include <uapi/linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct sock_evt {
    u32 pid;
    u32 fd;
    u64 ts_ns;
    char data[256];
};
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 15);
} rb SEC(".maps");

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(on_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
    struct sock_evt *evt;
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 ts = bpf_ktime_get_ns();
    evt = bpf_ringbuf_reserve(&rb, sizeof(*evt), 0);
    if (!evt) return 0;

    evt->pid = pid;
    evt->fd = sk ? sk->__sk_common.skc_fd : 0;
    evt->ts_ns = ts;

    void* data = NULL;
    bpf_probe_read_user(&data, sizeof(data), &msg->msg_iov->iov_base);
    if (data) {
        bpf_probe_read_user(&evt->data, sizeof(evt->data), data);
    }
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
"""

REDIS_URL = "redis://localhost:6379"

class EBPFIngest:
    def __init__(self):
        self.bpf = None
        self.queue = asyncio.Queue()

    def load_probe(self):
        self.bpf = BPF(text=EBPF_SOURCE_CODE)
        self.ringbuf = self.bpf["rb"]

    def _on_event(self, data):
        evt = {}
        evt['pid'], evt['fd'], evt['ts_ns'] = struct.unpack("IIQ", data[:16])
        raw_chunk = data[16:272]
        evt['data'] = raw_chunk.split(b'\x00')[0].decode(errors='ignore')
        asyncio.get_event_loop().call_soon_threadsafe(self.queue.put_nowait, evt)

    async def run(self):
        self.load_probe()
        rb = RingBuffer(self.ringbuf)
        rb.open_ring_buffer(self._on_event)
        while True:
            await asyncio.sleep(1)

    async def next_event(self):
        return await self.queue.get()

class ACScanner:
    def __init__(self, patterns):
        self.automaton = ahocorasick.Automaton()
        for idx, pat in enumerate(patterns):
            self.automaton.add_word(pat, (pat, idx, len(pat)))
        self.automaton.make_automaton()

    def scan(self, text):
        matches = []
        for end_idx, (pat, idx, patlen) in self.automaton.iter(text):
            start_idx = end_idx - patlen + 1
            matches.append((pat, start_idx, end_idx))
        return sorted(matches, key=lambda x: (x[1], -(x[2] - x[1])))

class RCUGuard:
    def __init__(self, redis_url):
        self.r = redis.from_url(redis_url, decode_responses=False)
        self.scanner = None

    async def set_patterns(self, patterns):
        self.scanner = ACScanner(patterns)

    async def guard_event(self, evt):
        matches = self.scanner.scan(evt['data'])
        now = int(datetime.utcnow().timestamp())
        zset_key = "ws:socket:index"
        evt_id = f"{evt['pid']}-{evt['fd']}-{evt['ts_ns']}"
        async with self.r.pipeline(transaction=True) as pipe:
            await (pipe.zadd(zset_key, {evt_id: now})
                      .expire(zset_key, 600)
                      .execute())
        if matches:
            try:
                os.kill(evt['pid'], signal.SIGKILL)
            except Exception:
                pass
        return matches

class Ledger:
    def __init__(self, redis_url):
        self.r = redis.from_url(redis_url, decode_responses=False)
        self.lock = asyncio.Lock()

    async def append(self, entry):
        async with self.lock:
            idx_bytes = await self.r.get("ws:ledger:idx")
            idx = int(idx_bytes.decode()) if idx_bytes else 0
            prev_hash = None
            if idx > 0:
                prev_hash = await self.r.hget(f"ws:ledger:{idx}", "digest")
                prev_hash = prev_hash.decode() if prev_hash else "GENESIS"
            else:
                prev_hash = "GENESIS"
            data = json.dumps(entry)
            digest = hashlib.sha256((data + "|" + str(prev_hash)).encode()).hexdigest()
            idx += 1
            key = f"ws:ledger:{idx}"
            await self.r.hset(key, mapping={
                "entry": data,
                "digest": digest,
                "prev_hash": prev_hash,
                "ts": int(datetime.utcnow().timestamp())
            })
            await self.r.set("ws:ledger:idx", idx)
            return digest

    async def audit(self):
        idx_bytes = await self.r.get("ws:ledger:idx")
        idx = int(idx_bytes.decode()) if idx_bytes else 0
        prev_hash = "GENESIS"
        for i in range(1, idx+1):
            rec = await self.r.hgetall(f"ws:ledger:{i}")
            entry = rec[b"entry"].decode()
            prev_hash_from_redis = rec[b"prev_hash"].decode()
            expected = hashlib.sha256((entry + "|" + prev_hash_from_redis).encode()).hexdigest()
            if expected != rec[b"digest"].decode():
                return False
            prev_hash = rec[b"digest"].decode()
        return True

app = FastAPI()
ebpf = EBPFIngest()
guard = RCUGuard(REDIS_URL)
ledger = Ledger(REDIS_URL)

@app.on_event("startup")
async def startup():
    asyncio.create_task(ebpf.run())
    await guard.set_patterns(["token", "secret", "llm", "password"])

@app.post("/kernel-event/")
async def push_event():
    evt = await ebpf.next_event()
    matches = await guard.guard_event(evt)
    await ledger.append({"type": "kernel", "event": evt, "matches": matches})
    return {"matches": matches, "event": evt}

@app.get("/ledger-audit/")
async def verify():
    ok = await ledger.audit()
    return {"audit_ok": ok}
