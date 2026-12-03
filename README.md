# ArgusX

A fast, multithreaded TCP port scanner written in C++. Point it at a host, a
hostname, or a CIDR block, set a thread budget, and it will print a colored
summary of open ports. Banner grabbing is optional.

No dependencies outside the standard library and your OS's socket API.

```
                :::     :::::::::   ::::::::  :::    :::  ::::::::          :::    :::
             :+: :+:   :+:    :+: :+:    :+: :+:    :+: :+:    :+:         :+:    :+:
           +:+   +:+  +:+    +:+ +:+        +:+    +:+ +:+                 +:+  +:+
         +#++:++#++: +#++:++#:  :#:        +#+    +:+ +#++:++#++           +#++:+
        +#+     +#+ +#+    +#+ +#+  ####         +#+        +#+          +#+  +#+
       #+#     #+# #+#    #+# #+#    #+  #+#    #+# #+#    #+#         #+#    #+#
      ###     ### ###    ###  ########   ########   ########          ###    ###
```

## What it does

- TCP connect scanning with a configurable per-port timeout
- Port ranges, lists, and combos: `80`, `1-1000`, `22,80,443`, `22,80,1000-2000`
- Single host, hostname, or CIDR block (`192.168.1.0/24`) as the target
- CIDR ranges are limited to 1,048,576 usable hosts to bound memory use
- No target given at all? It auto-detects your local subnet and scans that
- Optional banner grabbing on open ports
- Basic service name guessing off a small table of well-known ports
- Two-level threading: N threads scanning hosts in parallel, each with its
  own pool of port-scanning threads
- Windows and Linux, same codebase, platform-specific backends swapped in
  via `#ifdef`


## Usage

```
argusX [host] -p <ports> [options]
```

If `[host]` is left out, ArgusX auto-detects your local subnet and scans
every host on it.

**Host formats:**

| Format              | Meaning                          |
|---------------------|-----------------------------------|
| `192.168.1.10`       | single host / IP                 |
| `example.com`        | hostname                         |
| `192.168.1.0/24`     | CIDR block (every usable host; maximum 1,048,576) |

**Port formats:**

| Format          | Meaning        |
|------------------|----------------|
| `-p 80`          | single port    |
| `-p 1-1000`      | range          |
| `-p 22,80,443`   | list           |

**Options:**

| Flag             | Default | Description                          |
|------------------|---------|---------------------------------------|
| `-t <ms>`        | 400     | timeout per port, in milliseconds     |
| `--threads <n>`  | 500     | port-scanning threads                 |
| `--hosts <n>`    | 10      | parallel host threads (CIDR scans)    |
| `--banner`       | off     | grab service banners on open ports    |
| `--no-ping`      | off     | skip the quick host-discovery sweep    |

**Examples:**

```bash
argusX 192.168.1.1 -p 1-1000
argusX vigil -p 22,80,443 --banner
argusX 10.0.0.0/24 -p 22,80,443
argusX -p 1-1000              # no host -> auto-detect local subnet
```

For CIDR scans, the quick discovery sweep checks common ports to prioritize
responsive hosts. It does not filter the scan: every host in the requested
range still receives the requested port scan, including hosts that filter
the discovery ports. `--no-ping` skips this prioritization sweep.

`--threads` is the maximum number of port-scanning workers active at once
across all hosts. `--hosts` limits how many hosts are scanned concurrently;
when there are fewer port threads than host workers, the thread budget also
limits the number of concurrent hosts.

## How it's put together

| File               | What's in it                                                  |
|--------------------|------------------------------------------------------------------|
| `ArgusX.cpp`       | argument parsing, host-queue orchestration, entry point         |
| `scanner.hpp`      | `Scanner` class and shared types (`ScanConfig`, `PortResult`)    |
| `scanner.cpp`      | POSIX backend — raw sockets, non-blocking connect + `poll`       |
| `scanner_win.cpp`  | Winsock backend — same logic, Windows APIs                       |
| `common.cpp`       | port-string parsing, bounded CIDR-to-host-list expansion         |
| `UI.hpp`           | terminal output — the animated rainbow banner, hit table, usage  |

Both scanner backends live in the same source tree and get gated by
`#ifdef _WIN32` / `#ifndef _WIN32`, so only one of them actually compiles
into the binary on a given platform, regardless of which build system
you're using.



## License

This project is licensed under the MIT License. The full license text is included in the separate LICENSE file in this repository.

```
─────────────────────────────────────
     ◉ ◉ ◉    made by snadderad
         github.com/snadderad
─────────────────────────────────────
```
