# Performance

Load tests of a published gateway with `waf-loadtest` ([tests/Waf.LoadTests](../tests/Waf.LoadTests)). It sends the
same request over and over on a fixed number of keep-alive connections, each sending the next request as soon as the
answer has been read. So *requests/s* is what the gateway sustains at that concurrency, and the latencies are per
request, including the hop to the backend.

## Scenarios

| Scenario | Request | Expected answer |
|---|---|---|
| GET, clean | `GET /api/items/42?sort=name&page=2&q=blue+shoes`, the 16 headers Chrome sends (with cookies and a referer, all inspected by attack detection; the results below, from before step 61, were measured with 3); the backend answers with 1 KB of JSON | 200, forwarded |
| POST, 2 KB JSON | `POST /api/items` with a 2 KB JSON body, inspected by attack detection | 200, forwarded |
| GET, SQL injection | `GET /api/items?id=1' OR '1'='1`; blocked by attack detection, never reaches the backend | 403 |
| POST, 1 MB upload | `POST /api/upload` with 1 MB of text (`application/octet-stream`); the first 64 KB is inspected, the rest is forwarded without being held in memory (`--upload-mb` sets another size). Added in step 63 | 200, forwarded |

Each scenario also runs directly against the backend: the difference is the cost of the gateway. Any other answer
counts as an error.

**The gateway's configuration in the tests:**

- one route to the backend;
- attack detection on, including body inspection;
- the request log on, with each request written as it arrives;
- application log at `Warning`;
- the release build of the package, with its default garbage collector settings.

## Results

### Desktop: 2026-11-24, Intel Core i9-12900HK (14 cores, 20 threads), Windows 11, .NET 11.0.0

Package `WafGateway-win-x64` (self-contained). Load generator, backend and gateway share the machine. 32 connections,
20 s per scenario after 5 s warm-up:

| Scenario | Through | Requests/s | p50 ms | p95 ms | p99 ms | Max ms | Errors |
|---|---|---:|---:|---:|---:|---:|---:|
| GET, clean | backend directly | 147,778 | 0.17 | 0.33 | 0.95 | 79.7 | 0 |
| POST, 2 KB JSON | backend directly | 139,734 | 0.17 | 0.33 | 1.00 | 114.1 | 0 |
| GET, clean | gateway | 34,155 | 0.68 | 2.16 | 4.16 | 41.4 | 0 |
| POST, 2 KB JSON | gateway | 21,535 | 1.02 | 3.48 | 8.89 | 63.2 | 0 |
| GET, SQL injection (blocked) | gateway | 82,540 | 0.28 | 0.76 | 2.54 | 85.6 | 0 |

Gateway memory: 243 MB after start, peak 413 MB.

One connection, 10 s per scenario after 3 s warm-up. This shows the latency the gateway adds when it is not busy:

| Scenario | Through | Requests/s | p50 ms | p95 ms | p99 ms | Max ms | Errors |
|---|---|---:|---:|---:|---:|---:|---:|
| GET, clean | backend directly | 14,440 | 0.05 | 0.14 | 0.22 | 1.8 | 0 |
| POST, 2 KB JSON | backend directly | 13,585 | 0.06 | 0.13 | 0.23 | 5.8 | 0 |
| GET, clean | gateway | 1,794 | 0.50 | 1.15 | 1.59 | 6.1 | 0 |
| POST, 2 KB JSON | gateway | 2,332 | 0.38 | 0.75 | 1.02 | 13.5 | 0 |
| GET, SQL injection (blocked) | gateway | 5,632 | 0.16 | 0.32 | 0.45 | 5.8 | 0 |

**What these numbers say:**

- **Added latency:** about half a millisecond per forwarded request when the gateway is not busy (p50), and under
  5 ms at p99 with 32 busy connections. For a site behind it, this is well below the backend's own time.
- **Throughput:** tens of thousands of forwarded requests per second. That is far more than the sites this gateway is
  meant for will send, even with the load generator and the backend taking a share of the same CPU.
- **Blocked requests are cheap:** about 82,000/s. They get a short 403 without a trip to the backend, so an attack
  flood costs less than normal traffic.
  - Before step 36 every blocked request also wrote a line to the application log. That held blocked requests at about
    7,000/s and slowed all traffic (security review SR-2). The log is now capped at 60 such lines a minute.
- **Traffic counts (step 45) cost next to nothing:** counting a forwarded request takes about 27 ns, with no
  allocation. A blocked attack takes about 170 ns: it also reads the attack category and counts the source. At 2,000
  requests per second that is well under 0.1 ms of CPU per second. The numbers come from
  `dotnet run -c Release --project tests/Waf.Benchmarks -- --filter *TrafficCounter* --inProcess`, on the Windows
  machine above. Storing the counts happens in the background, once every 5 seconds.
- **Memory:** the Windows build uses the server garbage collector, with heaps per core. On a 20-thread machine it
  starts at about 240 MB and stays below 420 MB under load. [Memory](#memory-step-78) has newer, more detailed numbers
  for every collector setting.
- **CPU:** `waf-loadtest` also reports the gateway's CPU time. On a machine with many cores it mostly shows .NET's
  thread pool spinning while it waits for work: even the single-connection run showed more than 2 cores busy. So it
  is left out of the tables; compare throughput and latency instead.

### Large uploads and memory: 2026-12-01, same desktop, framework-dependent build

Step 63 added the upload scenario to check that memory stays bounded: the gateway reads at most `MaxBodyBytes` of a body
(plus one byte, to tell whether it is longer) into memory, and the rest spills to a temporary file while the body is
forwarded. Measured with `waf-loadtest serve` and `run --scenario upload` against `WafGateway.dll` from a Release build
(not the single-file package, so absolute numbers are lower than above), each size on a freshly started gateway:

| Uploads | Connections | Requests/s | p50 ms | p99 ms | Errors | Gateway memory, peak |
|---|---:|---:|---:|---:|---:|---:|
| 1 MB | 32 | 568 | 53.6 | 112.9 | 0 | 405 MB |
| 8 MB | 32 | 103 | 302.5 | 485.5 | 0 | 344 MB |
| 1 MB | 128 | 554 | 225.2 | 415.8 | 0 | 599 MB |

**What these numbers say:**

- **Memory does not grow with the body size.** Eight times larger bodies used *less* memory (fewer requests per second,
  so less garbage). If bodies were held in memory, 32 bodies of 8 MB alone would have added about 250 MB.
- **More connections at once use more memory**, about 2 MB per extra connection here: the server garbage collector
  grows its heaps with the allocation rate, and every connection has its own buffers. On a Raspberry Pi the
  workstation collector keeps this much lower; `install.sh --memory-max` caps it.
- **Throughput** is about 560 MB/s of uploads through the gateway, with the load generator and the backend on the same
  machine.

The whole suite on the same build (all scenarios, 32 connections, 10 s each): clean GET 11,410/s, 2 KB JSON POST
12,812/s, blocked SQL injection 63,699/s, 1 MB upload 591/s, no errors; gateway memory 237 MB after start, peak 448 MB.

### Linux (CI)

Every CI run load-tests the `linux-x64` package on the Ubuntu runner (job *Load test*, 10 s per scenario). The report
is on the run's summary page and is uploaded as the `loadtest-linux-x64` artifact. The runner's few shared cores carry
the load generator, backend and gateway together, so the numbers vary between runs and are far below a dedicated
machine. The job checks that no request fails under load, and that the gateway's peak memory stays within 20% of the
committed baseline (see [Memory](#memory-step-78)).

### Raspberry Pi

Not measured yet: no Raspberry Pi was available (step 78.2, #206). `deploy/linux/measure-memory.sh` measures one: it
runs the package and the load test in a temporary folder on spare ports (nothing installed, no root), idles an hour by
default, runs every scenario and writes the report and the memory as Markdown and JSON, with the board and the storage
of the data folder:

```bash
# On a PC: the load-test tool for the Pi
dotnet publish tests/Waf.LoadTests -c Release -r linux-arm64 --self-contained -p:PublishSingleFile=true -o loadtest-linux-arm64
# On the Pi, with the package unpacked (TMPDIR on the SSD to measure the SSD):
bash deploy/linux/measure-memory.sh wafgateway-linux-arm64 loadtest-linux-arm64/waf-loadtest
```

| Board | Storage | Scenario | Connections | Requests/s | p50 ms | p99 ms | Gateway memory (peak) |
|---|---|---|---:|---:|---:|---:|---:|
| | | | | | | | |

## Memory (step 78)

Measured 2026-12-02 with `waf-loadtest suite --seconds 10 --warmup 3 --idle-seconds 30` (32 connections, request log
and body inspection on), each setting on a freshly started gateway. The working set is what the operating system
counts for the process; *idle* is after 30 seconds without traffic; *peak* is the highest working set during the
scenarios. The requests per second of a run vary by a third or more from run to run on these shared machines, so read
the throughput columns as "about the same", not as an effect of the setting.

**Windows**: the desktop above (i9-12900HK, 20 logical cores, 64 GB), package `WafGateway-win-x64`:

| Garbage collector | After start | Idle | Peak | Clean GET/s | Blocked/s | 1 MB uploads/s |
|---|---:|---:|---:|---:|---:|---:|
| Server with DATAS (the default) | 188 MB | 196 MB | 458 MB | 7,984 | 53,042 | 512 |
| Server without DATAS (`DOTNET_GCDynamicAdaptationMode=0`, as .NET 8) | 205 MB | 219 MB | 953 MB | 11,924 | 55,214 | 630 |
| Workstation (`DOTNET_gcServer=0`) | 175 MB | 184 MB | 529 MB | 13,088 | 46,576 | 667 |
| Workstation without background collections (`DOTNET_gcConcurrent=0` too) | 185 MB | 195 MB | 519 MB | 12,975 | 47,945 | 492 |
| Server with DATAS and `DOTNET_GCConserveMemory=5` | 186 MB | 195 MB | 451 MB | 15,810 | 42,568 | 221 |

**Linux x64**: the same machine, package `wafgateway-linux-x64` in an Ubuntu 24.04 container limited to 4 CPUs (as the
GitHub runner; .NET sees 4 cores, so the server collector has at most 4 heaps):

| Garbage collector | After start | Idle | Peak | Clean GET/s | Blocked/s | 1 MB uploads/s |
|---|---:|---:|---:|---:|---:|---:|
| Server with DATAS (the default of the x64 builds) | 207 MB | 222 MB | 364 MB | 2,182 | 8,728 | 276 |
| Workstation (`DOTNET_gcServer=0`) | 211 MB | 226 MB | 508 MB | 1,873 | 10,710 | 255 |
| Workstation without background collections (the `linux-arm64` build's setting) | 211 MB | 228 MB | 464 MB | 1,930 | 10,582 | 270 |

**What these numbers say:**

- **DATAS is on** in the x64 builds (the gateway logs its collector at startup: `Garbage collector: server, background
  collections, DATAS on, …`), and it halves the peak on a machine with many cores: 458 MB against 953 MB without it.
- **Idle memory hardly depends on the collector**: 175 to 228 MB with every setting. The managed heap is only about
  35 MB of it (57 MB committed); the rest is the runtime itself and the code it runs: about 36,000 methods compiled at
  start, the framework's precompiled code of the single-file program as far as it is used, native libraries and
  thread stacks. On Linux the operating system counts the parts of the 134 MB program file that were used, which is
  why Linux idles somewhat higher than Windows.
- **On 4 cores the default collector peaks lowest.** The workstation collector, which the `linux-arm64` build uses to
  save memory on a Raspberry Pi, peaked 100 to 150 MB *higher* here, mostly during the 1 MB uploads. Whether that holds
  on a Raspberry Pi is measured in step 78.2 (#206) before the setting changes.
- **Conserve-memory** (`DOTNET_GCConserveMemory=5`) changed little: the heap is compact already.

**Where the memory goes.** Heap dumps (`dotnet-gcdump`, `dotnet-dump`; both in the repository's tool manifest:
`dotnet tool restore`) of the Windows gateway, idle and after the scenarios:

| | Idle | After the scenarios (2.5 minutes later) |
|---|---:|---:|
| Working set | 190 MB | 400 MB |
| Live managed heap | 36 MB | 92 MB |
| of which the caches of the non-backtracking regex engine (attack detection) | 2.5 MB | about 47 MB |
| of which buffers (Kestrel's pinned memory pool, byte arrays) | 0.6 MB | 14 MB |
| of which OpenTelemetry's metric points (51 metrics with 2,000 points each, allocated in advance) | 9 MB | 9 MB |
| Free space inside the heap (fragmentation) | small | 36 MB |

- **The regex caches grow with the variety of the input** and stay: the non-backtracking engine (no catastrophic
  backtracking, step 26) builds its state machine lazily and keeps every state it built. The signatures' regexes are
  shared by every engine, so a configuration change does not reset them.
- **Old engines are released after a configuration change**: after four changes with `wafctl` only two `WafEngine`
  objects were alive, the current one and the previous one (kept for the requests that were routed just before the
  swap).
- **The memory is not handed back soon after a burst**: 2.5 minutes after the load the live heap was still 92 MB and the
  working set 400 MB. Smaller regex caches, fewer pre-allocated metric points and handing memory back are step 78.2.
- **Trimming** (`PublishTrimmed`) would shrink the program from 139 MB to 38 MB, but the trimmed gateway does not start
  (Entity Framework Core, Blazor and ASP.NET Core Identity do not support trimming): see `Publish.props`.

**Targets** (step 78): idle under 150 MB on Windows is not met: 196 MB, of which about 140 MB is the runtime and its
code, not the gateway's data, so the managed-heap reductions of step 78.2 cannot get it there alone. The Raspberry Pi
targets (idle under 120 MB, peak under 200 MB in the Pi load test) wait for the Pi measurement.

**Memory in CI.** The CI load test (job *Load test*) reports the gateway's memory after start, idle and per scenario,
and fails when its peak is more than 20% above the committed baseline `tests/Waf.LoadTests/memory-baseline.json`
(442 MB, measured on the GitHub runner with 4 CPUs and the CI settings). The memory is also uploaded as `loadtest-memory.json`.
After an intended change, copy `peakMb` and `idleMb` (the idle working set) from the `loadtest-memory.json` of a CI run
into the baseline, with a line in `measured` about why.

## Flood protection

`waf-loadtest flood --gateway <WafGateway>` (step 72) starts the backend and the gateway with a TLS certificate for
`localhost` and a 5-second header timeout, and floods it. Meanwhile another client (from 127.0.0.2) and the admin UI
are asked once a second; the last two columns show how many of those were answered.

2026-12-02, the desktop above, framework-dependent Release build, default limits (100 connections and 50 new
connections a second per address):

| Flood | What the gateway did | Other client served | Admin UI served |
|---|---|---|---|
| 500 connections from one address at once | 50 kept open, 450 refused (limit 100 per address, 50 new per second) | 5/5 | 5/5 |
| Slowloris: 100 connections from 25 addresses sending a header byte per second | 100 disconnected after 6.0–7.1 s (header timeout 5 s), 0 still open | 9/9 | 9/9 |
| HTTP/2 rapid reset: streams opened and cancelled on one connection | connection closed by the gateway after 9,989 streams in 0.1 s | 1/1 | 1/1 |

The 500 connections are opened faster than 50 a second, so the limit per second refuses most of them before the
limit of open connections is reached. The rapid-reset connection was closed without a GOAWAY frame, which is how
Kestrel's own rapid-reset protection ends a connection that keeps resetting streams faster than they finish.

## Running the load tests

Build the tool once (it needs the .NET SDK; the gateway under test does not):

```bash
dotnet build tests/Waf.LoadTests -c Release
```

**Everything on one machine** (`suite`). It starts the backend (port 18500) and the gateway, with a temporary data
folder and ports 18080/18900, measures each scenario directly and through the gateway, prints the report and stops
everything again:

```bash
# Windows: a package from deploy/windows/Build-Package.ps1
tests/Waf.LoadTests/bin/Release/net11.0/waf-loadtest suite --gateway "$PWD/artifacts/windows/WafGateway-win-x64/WafGateway.exe"
# Linux: a package from deploy/linux/build-package.sh
tests/Waf.LoadTests/bin/Release/net11.0/waf-loadtest suite --gateway "$PWD/artifacts/linux/wafgateway-linux-x64/WafGateway"
```

The `suite` command's options:

- `--concurrency 32`: connections;
- `--seconds 20` and `--warmup 5`: time per scenario;
- `--output report.md`: also write the report to a file;
- `--no-request-log`: request log off;
- `--no-body-inspection`: body inspection off.

The gateway path must be absolute when the tool runs with `dotnet run`.

**A gateway on a Raspberry Pi.** The gateway runs as installed (`install.sh`), and a PC on the same wired network
runs the backend and the load. On the Pi itself they would take CPU from the gateway.

1. On the PC, start the backend on all interfaces: `waf-loadtest backend --address any --port 18500`.
2. In the gateway's admin UI, add a route to `http://<PC address>:18500`. Switch on body inspection under attack
   detection, as in the desktop tests.
3. Measure each scenario from the PC. Use `--direct` with the PC's own address for the baseline:

   ```bash
   waf-loadtest run --url http://<pi address>/ --scenario clean --concurrency 32
   waf-loadtest run --url http://<pi address>/ --scenario post --concurrency 32
   waf-loadtest run --url http://<pi address>/ --scenario attack --concurrency 32
   waf-loadtest run --url http://127.0.0.1:18500/ --scenario clean --direct
   ```

   Repeat with `--concurrency 1` for the latency the gateway adds.
4. Read the gateway's peak memory with `systemctl status wafgateway`.

Add `--host <name>` when the route matches a host name. Every test request ends up in the gateway's request log,
and the attack scenario also writes WAF events to the service log (at most 60 a minute). Measure on a test
installation, or expect these entries in the history.

The micro-benchmarks of the rule engine and the attack detectors are separate: `dotnet run -c Release --project
tests/Waf.Benchmarks` (BenchmarkDotNet).
