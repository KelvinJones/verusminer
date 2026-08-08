# verusminer

Experimental C++17 CPU Stratum miner for Verus-style workloads.

## Status

Implemented:
- Stratum TCP client with subscribe/authorize/notify parsing
- Mining work construction and multithreaded nonce scan loop
- CPU dispatch for scalar, AVX2, and AVX512 hash paths
- Reconnect loop on pool disconnect
- Structured share submit/response telemetry

Notes:
- This project is experimental and not production-hardened.
- Pool behavior may vary. Some pools may close the connection after share submission.

## Build

```bash
cmake -S . -B build
cmake --build build
```

## Run

```bash
cd build
./verusminer \
	--stratum eu.luckpool.net \
	--port 3957 \
	--user YOUR_WALLET \
	--threads 2 \
	--reconnect-delay 5
```

Required arguments:
- `--stratum <host>`
- `--port <port>`
- `--user <wallet>`
- `--threads <N>`

Optional arguments:
- `--reconnect-delay <seconds>` (default: `5`)

## Telemetry

The miner prints structured share telemetry lines:

- `SHARE_SUBMIT ts_ms=... req_id=... job_id=... extranonce2_len=... ntime=... nonce=...`
- `SHARE_RESPONSE ts_ms=... req_id=... latency_ms=... job_id=... result=... error=...`

Use `req_id` to correlate a submitted share with its pool response.

## Known Behavior

- Pools can differ in response style. Some return explicit submit responses quickly, others delay or close/reopen sessions.
- On disconnect, the miner retries after `--reconnect-delay` seconds.

## License

This repository is licensed under the MIT License. See `LICENSE`.
