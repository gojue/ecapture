// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Process-exec monitor.
//
// Emits one event per successful exec so the user-space monitor can discover
// new processes, classify their TLS stack and attach the matching keylog
// uprobes. Attachments are global (by file), so this only needs to fire on
// exec; user space deduplicates by the mapped file's (dev, ino) identity.
//
// The reported pid is the thread-group id as seen from the initial PID
// namespace, so the monitor must read the host's /proc.

#include "ecapture.h"

struct monitor_exec_event {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 1024);
} monitor_events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int monitor_exec(void *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 uid = (u32)bpf_get_current_uid_gid();

    if (filter_rejects(pid, uid)) {
        return 0;
    }

    struct monitor_exec_event ev = {};
    ev.pid = pid;
    ev.uid = uid;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_perf_event_output(ctx, &monitor_events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}
