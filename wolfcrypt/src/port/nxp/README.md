# wolfSSL NXP Hardware Acceleration Ports

wolfSSL supports hardware acceleration on NXP DCP, LTC (KSDK), LPC55S69,
SE050, QorIQ SEC, S32K3 HSE, and ELS/PKC.

## NXP LPC55S69

The LPC55S69 is a general purpose edge computing device, with dual ARM
Cortex-M33 cores running up to 150 MHz, 640/320 KB internal flash/ram,
TrustZone-M, a DSP accelerator, and extensive cryptographic acceleration.

wolfSSL supports the following hardware acceleration on the LPC55S69:
- TRNG
- HashCrypt (Hash/AES Crypto Engine)
  - AES (128, 192, 256) encrypt/decrypt
    - AES-CBC, AES-ECB, AES-CTR, AES-OFB, AES-CFB
  - SHA-1, SHA-256
- CASPER (Asymmetric Crypto Accelerator)
  - RSA verify/encrypt/decrypt (up to 4096-bit, public key only)

### LPC55S69 Hardware Acceleration Caveats

The following caveats should be noted about the LPC55S69 hardware acceleration:
- AES-CTR mode fails when the counter wraps from all FF's to 0.  User should
ensure this never happens, by properly managing the iv/counter in use.
- RSA acceleration is only supported for public keys.  Private key operations
will use a fully software implementation.
- When the HashCrypt engine is in use for SHA-1 or SHA-256, it must not be
interrupted with another hash request or an AES request.  The hash must be
completed before another operation is requested.  Only one SHA stream exists
at a time, so `NO_WOLFSSL_SHA256_INTERLEAVE` is set and a `wc_Sha256Update()`
after a `wc_Sha256GetHash()` restarts the stream.
- SHA-224 is unavailable when HashCrypt SHA is enabled.
- Hardware access is serialized with the wolfCrypt crypto HW mutex, enabled
automatically.  A threaded build setting `WOLFSSL_CRYPT_HW_MUTEX` to 0 is
rejected at compile time; use `SINGLE_THREADED` instead.  Being a software
mutex it does not arbitrate between the two cores -- do not drive either
accelerator from both.

### wolfSSL LPC55S69 Hardware Acceleration Enable

To enable only the TRNG, define the following symbol:

**`WOLFSSL_NXP_RNG_1`**

To enable all LPC55S69 hardware acceleration, including the TRNG,
define the following symbol:

**`WOLFSSL_NXP_LPC55S6X`**

NOTE: Both can be defined with no problem.

### LPC55S69 Hardware PUF

To enable the hardware PUF (SRAM PUF) port, define the following symbol and
build `wolfcrypt/src/port/nxp/hwpuf_port.c` along with the MCUXpresso
`fsl_puf.c` driver:

**`WOLFSSL_NXP_HWPUF`**

This is not enabled by `WOLFSSL_NXP_LPC55S6X`. The API is declared in
`wolfssl/wolfcrypt/port/nxp/hwpuf_port.h`:

- Provisioning (once per device):
  `nxp_hwpuf_Init` -> `nxp_hwpuf_Enroll` (store the activation code) ->
  `nxp_hwpuf_Deinit` -> `nxp_hwpuf_Init` -> `nxp_hwpuf_Start` ->
  `nxp_hwpuf_GenerateKey` (store the key code(s))
- Normal boot:
  `nxp_hwpuf_Init` -> `nxp_hwpuf_Start` -> `nxp_hwpuf_GetKey`
- `nxp_hwpuf_Zeroize` wipes PUF state and deinitializes the PUF; call
  `nxp_hwpuf_Init` before further use (no separate `nxp_hwpuf_Deinit` needed).

Key index 0, which the PUF delivers only over the hardware bus to the AES
engine, is not supported: `nxp_hwpuf_GenerateKey()` and `nxp_hwpuf_GetKey()`
reject it. Use key indices 1 to 15.

## NXP SE050

For details on wolfSSL integration with NXP SE050,
see [README_SE050.md](./README_SE050.md).

## NXP QorIQ SEC

The SEC is the security engine on NXP's QorIQ PowerPC T-series parts. It
shares the CAAM descriptor architecture used by the i.MX parts, but this is a
separate, self-contained port under `wolfcrypt/src/port/nxp/`; it does not
build any of `wolfcrypt/src/port/caam/`.

### Supported hardware

Verified on real silicon:

| Part | Board | SEC | Era | CCSRBAR |
|---|---|---|---|---|
| T2080E rev 1.1 | Curtiss-Wright VPX3-152 | 5.2 | 6 | `0xEF000000` |
| T1040E rev 1.1 | NXP T1040D4RDB | 5.0 | 6 | `0xFE000000` |

Both place the SEC at `CCSRBAR + 0x300000` with four job rings at `+0x1000`,
`+0x2000`, `+0x3000` and `+0x4000`, and both declare `fsl,sec-v4.0`
compatibility, so one driver covers them. They differ only in instance counts
and PKHA version, which affect throughput rather than the programming model:

| | T2080 | T1040 |
|---|---|---|
| Job rings / DECOs | 4 / 4 | 4 / 2 |
| AESA / MDHA units | 4 / 4 | 2 / 2 |
| RNG / PKHA units | 1 / 1 | 1 / 1 |
| PKHA version | 2 | 1 |

Note the device trees for both parts declare `fsl,sec-era = <5>`, but the
`CCBVID` register reports era 6 on both. The driver trusts the register.

#### The "E" suffix matters

QorIQ parts ship in security-enabled and security-disabled orderable
variants. A part without the SEC has no engine to talk to. `wc_SecQoriqInit()`
checks this at run time from the SVR (bit `0x80000`) and returns
`NOT_COMPILED_IN` on a non-E part rather than touching the block. U-Boot
prints the same thing as a trailing `E` on the CPU name, for example
`CPU0: T2080E`.

### What is accelerated

| Algorithm | Status |
|---|---|
| AES-CBC, AES-CTR, AES-ECB (128/192/256) | Supported |
| AES-GCM, including AAD | Supported with a 12 byte IV and a full 16 byte tag; engine checks the tag on decrypt |
| ECDSA sign and verify | Supported on any prime curve wolfCrypt carries, up to 1023 bits |
| ECDH shared secret | Supported on the same curves |
| RSA public and private operations | Supported up to 4096 bit, private key form 1 (d and n) |
| Finite field DH key agreement | Supported on the fixed FFDHE groups, via the same modular exponentiation |
| SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, MD5 | Driver API only, see below |
| RNG4 | Supported, seeds the wolfCrypt DRBG |
| DES/3DES, HMAC, CMAC, XTS, CCM | Not implemented yet |

Everything not implemented returns `CRYPTOCB_UNAVAILABLE`, so wolfCrypt falls
back to software. An unimplemented algorithm is a performance question, never
a correctness one.

#### Public key passes the curve parameters explicitly

The i.MX CAAM parts let a descriptor name one of a handful of built-in curves
with a small index (ECDSEL) instead of carrying the domain parameters, and
wolfSSL's i.MX port uses that. **It does not work on the QorIQ parts tested
here.** Every flag position in bits 25:17 of the protocol block, combined with
every curve index 0 to 31, is refused with DECO error `0x82`. So is the
"message representative is already hashed" flag in the operation's PROTINFO,
which comes back as DECO error `0x81`.

This port therefore supplies the prime, order, base point and curve
coefficients in the descriptor. That costs four extra words and a small
conversion from wolfCrypt's parameter tables, and in exchange it works for
**any prime curve wolfCrypt carries** rather than the five the engine has
built in, Brainpool and the SECP-K1 curves included. The only ceiling is
the PKHA's 1023 bit width.

Two cases fall back to software because the engine cannot express them:

- A key with no public point loaded. wolfCrypt derives one during a software
  verify; the engine has no equivalent, and handing it zeros would produce a
  spurious "bad signature".
- A message representative that reduces to zero. ECDSA is degenerate there
  and the engine refuses it.

Signing draws its per-signature nonce from RNG4 inside the engine, so
`wc_SecQoriqEccSign()` instantiates the RNG if it is not already running.
A descriptor submitted without it fails with CCB error `0x54`, "RNG not
instantiated".

#### RSA and Diffie-Hellman

RSA reaches the callback at `wc_RsaFunction`, which is the raw exponentiation
with padding already applied or not yet stripped, so it maps straight onto the
engine's two RSA protocols. Private key operations use form 1, which takes `d`
and `n` directly; the CRT forms want the prime factors and buy speed this port
does not need to chase yet.

Offloading a private key operation bypasses wolfCrypt's own base blinding.
That blinding exists to protect the *software* modular exponentiation from
timing analysis, and the engine is not the code it defends, but a build that
would rather keep it can leave RSA in software with
`WOLFSSL_SEC_QORIQ_NO_RSA`.

Finite field Diffie-Hellman is that same modular exponentiation with the group
prime as the modulus, so DH offload comes and goes with the RSA half of the
port: a build without RSA (`NO_RSA`, or `WOLFSSL_SEC_QORIQ_NO_RSA`) keeps FFDHE
in software even though the PKHA itself could compute it. Reaching it needed a
new callback hook in wolfCrypt: `WC_PK_TYPE_DH` was in the enum but had no
entry in `wc_CryptoInfo`, no `wc_CryptoCb_Dh()` and no call site in `dh.c`, so
no port could offload DH at all. That hook is part of this work.

Only key agreement is routed, and only over the fixed FFDHE groups. That is
what TLS uses, and it is the whole intended scope: **DH parameter generation
is not supported and will not be**, on the engine or through the callback.
Key generation also stays in software, so the private exponent comes from the
caller's `WC_RNG` rather than from a device.

#### Hashing is not routed through the crypto callback

The driver implements single-shot hashing (`wc_SecQoriqSha256()` and friends)
but does not answer `WC_ALGO_TYPE_HASH`. wolfCrypt calls the device once per
`Update` and again for `Final`, which needs either the streaming descriptor
(class 2 context saved and restored around each call) or `WOLFSSL_HASH_KEEP`
so wolfCrypt accumulates the message and asks once. The hardware supports
streaming; the driver does not implement it yet. Until then hashing through
the normal wolfCrypt API stays in software.

#### RNG feeds the DRBG, it does not replace it

The router answers `WC_ALGO_TYPE_SEED` only. `WC_ALGO_TYPE_RNG` is
deliberately left unhandled so `wc_RNG_GenerateBlock()` keeps running
wolfCrypt's own DRBG, seeded from the SEC through `wc_GenerateSeed()`.
Answering RNG directly would hand callers raw engine output and take
wolfCrypt's DRBG, its reseeding policy and its health checks out of the path.

RNG4 powers up with no DRBG state handle instantiated, and neither U-Boot nor
wolfBoot does it on the boards tested (`RDSTA` reads 0). `wc_SecQoriqRngInit()`
performs the instantiation, retrying with a wider entropy sample (up to and
including the documented maximum delay) if the statistical checks reject the
attempt. It runs exactly once, inside `wc_SecQoriqInit()` before the crypto
callback is registered, because the status check and TRNG programming are not
atomic and must never race a second initialiser; if it fails, hardware
seeding is recorded unavailable and seeding stays with the platform source.

### Building

    ./configure --host=powerpc-linux-gnu CC=powerpc-linux-gnu-gcc \
                --enable-sec-qoriq=baremetal --enable-aesgcm

`--enable-sec-qoriq` selects the environment backend:

- `baremetal` (default) is a flat, identity mapped address space, which is how
  U-Boot and wolfBoot leave the e5500/e6500. DMA memory comes from a static
  pool. This is the tested path.
- `linux` maps the SEC through `/dev/mem`. The engine never DMAs through
  ordinary process pages (they can be migrated or copied-on-write behind any
  `/proc/self/pagemap` snapshot): every job's descriptor and data buffers
  are staged through one pinned, pre-faulted, contiguity-verified bounce
  arena (`SEC_QORIQ_ARENA_SZ`, default 128 KB), and pagemap is consulted
  only for that driver-owned memory, re-verified before each job. It
  initialises on a stock kernel but **does not offload anything on a typical
  36-bit part**; see "The Linux backend on a 36-bit part" below before using
  it.
- `sim` is a host-runnable model of the job ring used by the in-tree tests:
  it runs on any architecture, executes descriptors with wolfCrypt's own
  software crypto, and adds fault injection for the timeout, reset and
  status-decode paths. It exists for `make check` and development, never for
  production.

The same port builds through CMake with
`-DWOLFSSL_SEC_QORIQ=baremetal|linux|sim` (or `yes`, which selects
`baremetal`).

##### The Linux backend on a 36-bit part

Exercised on a T1040D4RDB running the board's stock Linux 3.12. Three things
have to be right before the engine is even reachable, and one of them is
currently a wall:

1. **Use the operating system's view of CCSR.** These parts have a 36-bit
   physical address space, so under Linux CCSR is at `0xF_FE000000`, not the
   `0xFE000000` that bare metal sees. Set `SEC_QORIQ_CCSRBAR_PHYS` (a 64-bit
   value, separate from `SEC_QORIQ_CCSRBAR`) and build with
   `-D_FILE_OFFSET_BITS=64` so `off_t` can carry the mmap offset. Getting this
   wrong maps ordinary DRAM, and `CONFIG_STRICT_DEVMEM` refuses it with
   "Program ... tried to access /dev/mem between fe0e0000->fe0e1000".
2. **Release the job ring from the kernel.** The in-tree `caam` driver claims
   all four rings at boot. Unbind the one this driver uses:
   `echo ffe301000.jr > /sys/bus/platform/drivers/caam_jr/unbind`.
3. **The 4 GB pointer limit stops the offload.** The driver runs the engine in
   32-bit descriptor pointer mode, so it refuses any buffer whose physical
   address does not fit in 32 bits. On a 4 GB board ordinary user pages sit
   well above that (measured: virtual `0x100b4f10` -> physical
   `0x1_EF9C2F10`), so every job is refused, the callback returns
   `CRYPTOCB_UNAVAILABLE`, and software quietly does the work.
   `wolfcrypt_test` therefore passes in full while offloading nothing, and the
   benchmark's HW and SW rows come out identical (RSA-2048 public 790.6 vs
   788.9 ops/s). Making this useful needs either 64-bit descriptor pointer
   mode (`MCFGR[PS]`), or DMA buffers below 4 GB. The second is reachable
   without a kernel driver: boot with `mem=` so Linux stops managing the top
   of DDR, then carve the arena out of that reserved range through
   `/dev/mem`. It is contiguous, it is below the limit, and being outside
   System RAM is also what lets `CONFIG_STRICT_DEVMEM` map it. That costs a
   boot argument rather than a code change, and is how the separate
   `--enable-caam=linux` backend reaches the same engine.

The fallback behaving silently is by design, but it does mean a Linux user has
no signal that nothing is being accelerated. Check the offload counters in
`SecQoriqDev` rather than assuming.

##### Bare metal chain-loaded from U-Boot

The same silent fallback bites on bare metal when the application is loaded by
something that has already brought the CAAM up. wolfBoot never touches the
engine, so an application it starts finds `MCFGR[PS]` at its reset value and
offloads normally. U-Boot does initialise the CAAM, and leaves it in 64-bit
pointer mode: on a T1040D4RDB, `MCFGR` reads `0x000122F1` at the U-Boot prompt.
`wc_SecQoriqInit()` refuses that rather than hand the engine descriptor
pointers it will read as 64-bit, and returns `NOT_COMPILED_IN` (-174), so
everything runs in software.

The distinction matters because the symptom is one line of output:
`QorIQ SEC: init failed (-174), software only` instead of
`QorIQ SEC: enabled`. The test suite passes either way. When measuring or
regression-testing, read the offload counters, and either start the
application from wolfBoot or clear `MCFGR[PS]` before entry.

Enabling the port forces `WOLF_CRYPTO_CB` on. A minimal build that wants to
call the driver API directly without the callback layer can define
`WOLFSSL_SEC_QORIQ_NO_CRYPTOCB`.

#### Configuration macros

| Macro | Default | Meaning |
|---|---|---|
| `SEC_QORIQ_CCSRBAR` | `0xFE000000` | Physical base of the CCSR window. Board and boot-loader specific: the CW VPX3-152 U-Boot relocates it to `0xEF000000`. |
| `SEC_QORIQ_CCSRBAR_PHYS` | `SEC_QORIQ_CCSRBAR` | The same window as the OS sees it, as a 64-bit value. Only the Linux backend uses it. On a 36-bit part CCSR is `0xF_FE000000`. |
| `SEC_QORIQ_JR_INDEX` | 0 | Which of the four job rings to claim. |
| `SEC_QORIQ_RING_SIZE` | 4 | Entries per ring. |
| `SEC_QORIQ_MIN_OFFLOAD_SZ` | 256 | Below this many bytes, AES-CBC/CTR/ECB go to software. See the benchmarks. |
| `SEC_QORIQ_DMA_POOL_SZ` | 8192 | Bare-metal static pool backing the job rings. |
| `SEC_QORIQ_ARENA_SZ` | 131072 | Linux pinned bounce arena. Bounds the largest job, since every descriptor and buffer is staged through it. |
| `WOLFSSL_SEC_QORIQ_DEVID` | `0x53454351` | devId used to select the engine. |
| `WOLFSSL_SEC_QORIQ_NO_PKHA` | undefined | Leave ECDSA and ECDH in software even on a part with a PKHA. |
| `WOLFSSL_SEC_QORIQ_NO_RSA` | undefined | Leave RSA in software, keeping wolfCrypt's base blinding. Also keeps FFDHE in software, which rides the same protocol. |
| `WOLFSSL_SEC_QORIQ_SWAP_REGS` | undefined | Reserved. Defining it is currently a compile error: it would swap MMIO access but not descriptor or ring words, so a little-endian host needs that added first. |

### Verification

`wolfcrypt_test()` passes in full with the engine enabled: **28 tests, zero
failures**, on the CW VPX3-152 (T2080E) bare metal under wolfBoot's test-app.
That run pushed **3,407,201 descriptors** through the job ring.

The port also exposes offload counters on `SecQoriqDev` (`jobCount`,
`cbHashCount` / `cbHashOffload`, `cbCipherCount` / `cbCipherOffload`,
`cbPkCount` / `cbPkOffload`, `cbSeedCount`) so a build can prove what actually
reached the engine rather than inferring it from timings. On the run above:
cipher 3,407,450 seen and 3,407,201 offloaded, hash 343,747 seen and **0
offloaded**, which is exactly what the identical SHA software/hardware rows
below should look like.

### Performance

#### wolfCrypt benchmark, software versus engine

`wolfcrypt/benchmark`, `BENCH_EMBEDDED` (1 KB buffers), on the CW VPX3-152
(T2080E, CPU 1200 MHz). wolfCrypt prints the software and hardware rows from
the same run, so these are directly comparable. MiB/s.

| Algorithm | Software | SEC | Speedup |
|---|---:|---:|---:|
| AES-128-CBC-enc | 21.96 | **122.83** | 5.6x |
| AES-128-CTR | 22.08 | **119.06** | 5.4x |
| AES-128-GCM-enc | 8.07 | **107.42** | 13.3x |
| AES-256-GCM-enc | 6.94 | **102.50** | 14.8x |
| AES-128-GCM-enc-no_AAD | 8.19 | **118.99** | 14.5x |
| AES-256-GCM-enc-no_AAD | 7.19 | **107.20** | 14.9x |
| SHA-256 | 36.83 | 36.31 | not offloaded |
| SHA-384 | 20.25 | 20.09 | not offloaded |

Public key, same run, in operations per second:

| Operation | Software | SEC | Speedup |
|---|---:|---:|---:|
| ECDSA P-256 verify | 49.39 | **591.98** | **12.0x** |
| ECDSA P-256 sign | 89.53 | **785.66** | **8.8x** |
| ECDHE P-256 agree | 100.18 | **803.40** | **8.0x** |

Verify gains the most, which is the right way round: it is the operation a
TLS client performs on every handshake and the slowest of the three in
software. At 1.69 ms against 20.2 ms, certificate chain validation stops being
the dominant cost of a connection on this silicon.

AES-GCM is the standout at 13-15x, and it is also the TLS 1.3 record cipher.
Software GHASH on this core has no carryless-multiply support and runs at a
flat 7-8 MiB/s no matter the key size, so the engine wins by a wide margin.
The SHA rows are unchanged because hashing is deliberately not routed; see
above.

These numbers were taken with `NO_ASM=1`. The PPC assembly cannot be enabled
in the same run because wolfSSL's PPC asm SHA-512/384 currently fails the
large streaming-input case in `wolfcrypt_test()` (`test.c:7069`), a
pre-existing issue unrelated to this port.

#### wolfCrypt benchmark on the T1040D4RDB

`wolfcrypt/benchmark`, 1 KB blocks, on the NXP T1040D4RDB (T1040E, e5500, 1400
MHz), built with the port's default configuration: SP math with PowerPC
assembly enabled. Both rows come from the same run. Offload was confirmed from
the driver counters (2,896,257 jobs submitted, cipher 100% offloaded), not
inferred from the timings.

| Algorithm | Software | SEC | Speedup |
|---|---:|---:|---:|
| AES-128-CBC-enc | 55.22 | **99.11** MiB/s | 1.8x |
| AES-256-CBC-enc | 40.06 | **97.88** MiB/s | 2.4x |
| AES-128-GCM-enc | 35.83 | **96.80** MiB/s | 2.7x |
| AES-256-GCM-enc | 29.19 | **93.07** MiB/s | **3.2x** |

Public key, same run, operations per second:

| Operation | Software | SEC | Speedup |
|---|---:|---:|---:|
| ECDHE P-256 agree | 479.24 | 499.33 | 1.0x |
| ECDSA P-256 verify | 422.21 | 355.79 | **0.8x** |
| ECDSA P-256 sign | 769.24 | 490.34 | **0.6x** |

Note the ECC rows: against SP math on a 1.4 GHz e5500, **the SEC does not win at
P-256**. It ties on ECDH and loses on sign, because software does the operation
in about 1.3 ms while a PKHA job costs what it costs regardless of operand
size. This differs from the T2080 table above, which was taken with `NO_ASM=1`
against a much slower software baseline. Offload is a per-operation decision,
not a per-chip one: on this part the win is bulk symmetric crypto.

RSA and DH are not built into this configuration, so they are not measured
here.

Reproducing this does not need TRACE32 or a NOR flash. Build the wolfBoot
bare-metal test app with `SEC_QORIQ=1 SEC_QORIQ_CCSRBAR=0xFE000000UL
WOLFCRYPT_BENCHMARK=1 CFLAGS_EXTRA=-DAPP_SKIP_WOLFBOOT_STATE`, then from the
board's U-Boot prompt `tftp 0x70000000 <image.bin>` and `go 0x70000000`.
**Clear the long-pointer bit first**: stock U-Boot leaves `MCFGR[PS]` set
(`md 0xFE300004` reads `0x000122f1`) and the driver then declines with
`NOT_COMPILED_IN`, printing "init failed (-174)". `mw 0xFE300004 0x000022f1`
clears it. Miss that step and the benchmark's HW rows silently equal its SW
rows.

#### Size sweep from the bring-up harness

A separate bare-metal harness measured the same operations across buffer
sizes to find where offloading starts to pay. Both sides ran in the same
binary over the same buffers, timed with the e6500 timebase, in KB/s.
`SEC/SW` above 1.00 means the engine wins.

Software here is the configuration wolfBoot ships on this board: PPC32
assembly for SHA, plain C for AES.

| Algorithm | Size | SEC | Software | SEC/SW |
|---|---:|---:|---:|---:|
| SHA-256 | 64 | 17568 | 20782 | 0.84x |
| SHA-256 | 256 | 63891 | 36286 | 1.76x |
| SHA-256 | 1400 | 218644 | 45021 | 4.85x |
| SHA-256 | 16384 | 440574 | 48021 | 9.17x |
| SHA-384 | 64 | 17459 | 7288 | 2.39x |
| SHA-384 | 256 | 58757 | 13123 | 4.47x |
| SHA-384 | 1400 | 194183 | 22217 | 8.74x |
| SHA-384 | 16384 | 368240 | 26954 | 13.66x |
| AES-128-CBC | 64 | 13720 | 22389 | 0.61x |
| AES-128-CBC | 256 | 49356 | 35612 | 1.38x |
| AES-128-CBC | 1392 | 165630 | 42376 | 3.90x |
| AES-128-CBC | 16384 | 322236 | 44089 | 7.30x |
| AES-128-GCM | 64 | 13269 | 5760 | 2.30x |
| AES-128-GCM | 256 | 47029 | 7528 | 6.24x |
| AES-128-GCM | 1400 | 161533 | 8169 | 19.77x |
| AES-128-GCM | 16384 | 320900 | 8335 | 38.50x |

There is a fixed per-job cost of roughly 3.5 microseconds: descriptor
construction, two cache flushes, the ring write, the MMIO kick and the
completion poll. That is why every SEC row at 64 bytes lands near 13-17.5
MB/s regardless of algorithm. Above about 1 KB it amortises away and the
engine reaches 320-440 MB/s.

Consequences worth knowing:

- **AES-GCM wins at every size**, including 64 bytes, because software GHASH
  on this core has no carryless-multiply support and runs at a flat 8 MB/s.
  This is also the TLS 1.3 record cipher, so it is the case that matters most.
- **SHA-384 wins at every size**, because the 64-bit SHA-512 core is expensive
  in 32-bit software.
- **SHA-256 and AES-CBC lose below roughly 128 bytes.** Both have fast
  software paths here. `SEC_QORIQ_MIN_OFFLOAD_SZ` keeps small AES buffers in
  software for this reason.

The driver currently uses one job ring, submits one descriptor at a time and
busy-waits for completion. The T2080 has four rings and four DECOs, so
batching or overlapping submissions would cut the effective per-job cost and
move the crossover down toward small-record sizes.

### Limitations

- Buffers must be physically contiguous. There is no scatter-gather support,
  so fragmented TLS records need to be linearised by the caller. The Linux
  backend verifies contiguity page by page and refuses a buffer that
  straddles non-adjacent frames rather than DMAing past the first one.
- A single command carries at most 64 KB. Hashing chains multiple FIFO loads
  to cover longer messages; AES does not, so the callback declines larger AES
  buffers and lets software take them.
- AES-GCM accepts only a 12 byte IV. The AESA derives J0 = IV || 0^31 || 1,
  which is the SP 800-38D construction for that length only; other lengths
  need J0 = GHASH(IV || pad || len(IV)), which the engine does not do.
- AES-GCM accepts only a full 16 byte tag. The engine performs the ICV
  comparison itself on decrypt and rejects a truncated tag, so shorter tags
  go to software. TLS always uses 16.
- Public key covers ECDSA, ECDH, RSA and finite-field DH agreement. Key
  generation stays in software for all of them, so that the caller's `WC_RNG`
  remains the source of the private key. RSA private-key operations use the
  plain private exponent `d`; the CRT form (`p`, `q`, `dP`, `dQ`, `qInv`) is
  not implemented, so a CRT key still exponentiates against the full modulus
  rather than taking the faster path.
- The domain parameters are converted from wolfCrypt's tables on every public
  key call. It is a few hundred bytes of byte-string work against a
  millisecond of engine time, so it does not show up in the measurements
  above, but caching them per curve is the obvious next saving.
- ECDSA sign uses the engine's internal per-signature nonce rather than the
  `WC_RNG` the caller passed, because the protocol descriptor generates it in
  hardware. Deterministic ECDSA (RFC 6979) and a nonce installed with
  `wc_ecc_sign_set_k()` therefore cannot be offloaded and fall back to
  software, so the configured nonce is honoured rather than silently
  replaced.
- A digest wider than the curve order is reduced to the leftmost order bits,
  as ECDSA prescribes, so SHA-384 or SHA-512 over P-256 offloads normally.
  The one shape declined is a curve whose order does not fill the fixed width
  block, because wolfCrypt finishes such a truncation with a sub-byte shift
  that this layout cannot express, and copying whole bytes instead would
  build a signature its own verifier rejects. No curve in common use is
  affected: P-256 and P-384 have byte aligned orders, and P-521 never
  truncates, no digest wolfCrypt carries being wider than its 521 bit order.
- The port is stack hungry on the public key paths, roughly 900 bytes on top
  of what wolfCrypt's own ECC frames need (a `MAX_ECC_BYTES * 9` domain
  parameter block plus a `MAX_ECC_BYTES * 4` scratch in the router). Bare
  metal targets should budget for it or build with `WOLFSSL_SMALL_STACK`,
  which moves both to the heap. Every driver call also carries a
  `SecQoriqDesc` on its stack, about 800 bytes now that it records the
  buffer table resolved at submission.
- 32-bit descriptor pointers only. All DMA buffers must live below 4 GB.
  `wc_SecQoriqInit()` refuses to run if the engine is already in 64-bit
  pointer mode, and buffer translation fails rather than truncating.
- AES-CBC/CTR/ECB require whole 16-byte blocks. Partial-block CTR, where
  wolfCrypt keeps leftover keystream, falls back to software.
- One job ring, polled, serialised on the wolfSSL hardware mutex. No
  interrupt support and no concurrent submission.
- Output buffers should not share a cache line with data another thread
  writes while a job is in flight. The driver flushes before submitting and
  invalidates afterwards, which is safe for its own accesses, but a
  concurrent writer to an adjacent object in the same line can still lose an
  update on a non-coherent path.
- Errors that can only occur before a descriptor is handed to the engine
  (argument and shape validation, an unmappable buffer, a missing
  capability) fall back to software through the crypto callback. `WC_HW_E`
  is a hard error by design: it can be raised after submission, when the
  engine may already have modified an in-place buffer or a chaining IV, and
  a silent software retry would compute over corrupted state. A dead engine
  still falls back cleanly for subsequent operations because the router's
  device checks decline before dispatch.
- Single-shot hashing is bounded by the 64-word descriptor at 30 FIFO loads,
  about 1.9 MB of message; larger inputs are refused with `BAD_FUNC_ARG`
  (`wc_SecQoriqHash` is only reachable through the direct driver API, the
  callback router never routes hashing).
- RNG4 instantiation runs exactly once, inside `wc_SecQoriqInit()` before
  the crypto callback is registered, because the RDSTA check and TRNG
  programming are not atomic. If every entropy delay up to the maximum is
  rejected, hardware seeding is recorded unavailable and seeding stays with
  the platform source; later RNG users only re-read RDSTA (side-effect free)
  in case another agent instantiated the handle.
- In-tree tests run against the simulated backend: `./configure
  --enable-sec-qoriq=sim && make check` (any host) exercises the job ring
  state machine with fault injection - submission, completion, timeout, the
  ring-reset / DMA-reset / poisoned-device escalation, status decoding,
  `jobCount` accounting - plus known answers for AES CBC (out-of-place and
  in-place), GCM including corrupted-tag rejection and plaintext scrubbing,
  multi-chunk hashing, RNG4 instantiation retry and exhaustion, and
  FFDHE-2048 agreement through the modexp protocol descriptor, each
  cross-checked against the software implementation. The `sec-qoriq.yml`
  workflow runs this plus PowerPC cross-compiles of both real backends on
  every PR.
- Real hardware remains the final gate: the port was validated with an
  external bare-metal known-answer harness covering hashing, AES CBC/CTR/ECB,
  GCM including a corrupted-tag rejection, RNG4, and ECDSA/ECDH cross-checked
  against the software implementation.

## NXP EdgeLock Secure Enclave (ELE)

For i.MX 8ULP / 93 / 95, where NXP replaced CAAM with the EdgeLock Secure
Enclave. Implemented as a crypto callback device; TRNG only so far.

```sh
./configure --enable-ele
cmake -B build -DWOLFSSL_ELE=yes
```

Either defines `WOLFSSL_NXP_ELE` and turns on crypto callbacks. Register the
device before use:

```c
wolfCrypt_Init();
wc_EleCryptoCb_RegisterDevice(WOLFSSL_NXP_ELE_DEVID);
wc_InitRng_ex(&rng, NULL, WOLFSSL_NXP_ELE_DEVID);
```

Registration is left to the application rather than done in `wolfCrypt_Init()`:
the hwrng node is root-only by default, so registering unconditionally would
fail every RNG call in an unprivileged process instead of using software. The
enclave id is not made the default `WC_USE_DEVID` either, since that id also
steers the one-shot hashes, curve25519 and `wc_rng_new()`;
`WOLFSSL_NXP_ELE_USE_DEVID` opts in, and only maps the id - nothing registers
the device on the application's behalf.

| Macro | Default | Purpose |
|---|---|---|
| `WOLFSSL_NXP_ELE` | off | Enable the port |
| `WOLFSSL_NXP_ELE_DEVID` | `0x454C45` | Crypto callback device id |
| `WOLFSSL_NXP_ELE_TRNG_DEVICE` | `/dev/hwrng` | Enclave TRNG character device |
| `WOLFSSL_NXP_ELE_TRNG_CURRENT` | `/sys/.../rng_current` | Where the active hwrng provider is named |
| `WOLFSSL_NXP_ELE_TRNG_NAME` | `ele-trng` | Provider name required of that node |
| `WOLFSSL_NXP_ELE_TRNG` | on | Build the TRNG support |
| `WOLFSSL_NXP_ELE_NO_TRNG` | off | Do not build the TRNG support |
| `WOLFSSL_NXP_ELE_NO_TRNG_CHECK` | off | Do not verify the active hwrng provider |
| `WOLFSSL_NXP_ELE_USE_DEVID` | off | Also make the enclave id the default `WC_USE_DEVID` |

Anything unimplemented returns `CRYPTOCB_UNAVAILABLE`, so wolfCrypt falls back
to software. The TRNG arrives through the Linux hwrng framework, so no NXP
userspace library is needed, but that node serves whichever provider
`rng_current` names: registration and every read require that name to be
`ele-trng` and return `WC_HW_E` otherwise, which
`WOLFSSL_NXP_ELE_NO_TRNG_CHECK` skips for a custom node. Registration also
opens the device, so an unprivileged process is refused up front rather than
handed a device whose every seed request fails. The TRNG needs a filesystem
and is left out under `NO_FILESYSTEM`. A host without the enclave can still
exercise the read path by building with `WOLFSSL_NXP_ELE_NO_TRNG_CHECK` and
`WOLFSSL_NXP_ELE_TRNG_DEVICE` pointed at a readable entropy source.

Hash, AES, HMAC/CMAC and public key need the enclave HSM interface
(`/dev/hsm0_ch0`), which requires NXP's `imx-secure-enclave` library and a
kernel carrying NXP's downstream `ele_mu` driver; the upstream `fsl-se` driver
rejects userspace SAB writes with `EINVAL`. The enclave exposes no post-quantum
algorithms, so ML-KEM and ML-DSA stay on the CPU.

## NXP EdgeLock (ELS + PKC)

`els_pkc_port.c` offloads wolfCrypt to the EdgeLock subsystem found on the
RW612 and related parts, through the crypto callback interface. The ELS
peripheral serves SHA-256, SHA-384, SHA-512, AES (ECB/CBC/CTR), AES-GCM, CMAC,
the DRBG, every P-256 ECDSA verify, and P-256 signing with a key that names a
slot; the PKC coprocessor serves RSA, X25519, and the rest of ECDSA, P-256
signing with ordinary key material included. Five key store operations cover
importing and exporting wrapped keys, deriving one key from another, deleting
a key, and reading back what a slot holds. Generating happens through
`wc_ecc_make_key()` instead. NXP rates the ELS DRBG at 128 bits of security
strength, which caps wolfCrypt's Hash-DRBG at 128 bits where it supplies the
seed.

Anything the hardware does not serve is declined with `CRYPTOCB_UNAVAILABLE`
and completed in software, so an unsupported algorithm or key size costs
performance, never correctness. A hardware failure is deliberately not
treated as a decline: it is reported, so a caller that ignores the return
cannot walk away with a confident bad result.

`wolfCrypt_Init()` brings the subsystem up and registers the callback, and
`wc_CryptoCb_DefaultDevID()` answers `WOLFSSL_ELS_PKC_DEVID`, so a context
created without an explicit device still reaches the hardware.
`WC_NO_DEFAULT_DEVID` turns that off and leaves routing to the caller.

Keys that live in the ELS key store are referenced rather than exported.
`wc_ElsPkc_EccUseSlot()`, `wc_ElsPkc_AesUseSlot()` and
`wc_ElsPkc_CmacUseSlot()` attach a slot reference to a key, so the private
key never leaves the hardware. They are the documented entry point:
`wc_ElsPkc_MakeKeyRef()` is the lower-level primitive they build on, and for
ECC the helper additionally pins the curve to P-256.

### Hardware behaviour worth knowing

**A rejected request resets the SoC, by default.** ELS answers an invalid key
permission or a failed unwrap by signalling the Intrusion and Tamper Response
Controller, which on its reset-on-tamper default drives a chip reset rather
than returning an error. The port validates every slot reference against the
hardware in software before issuing a command, and does not cancel an
operation already in flight, because
`mcuxClEls_Reset_Async(MCUXCLELS_RESET_CANCEL)` is itself a tamper event. An
integration that has retargeted the ITRC can define
`WOLFSSL_ELS_PKC_ALLOW_CANCEL`, and a late completion interrupt then cancels
and fails the operation instead of degrading to the vendor's synchronous
wait. Do not probe the hardware with deliberately malformed references.

**ELS is a system-wide peripheral, and the port's lock covers only wolfSSL.**
Every operation is an `_Async` call followed by
`mcuxClEls_WaitForOperation()`, serialized under one mutex. An application
calling `mcuxClEls` directly, or a second OS task, can drive the peripheral
behind wolfSSL's back, and an integration that mixes the two has to arbitrate
above both. Reaching the hardware through wolfPSA does not raise this: that
provider is itself a wolfCrypt caller, so it arrives through the same lock.

**Completion is interrupt-driven where a kernel is available**, with the
vendor busy-spin as the fallback before the interrupt is armed. Crypto calls
from an ISR work only in a single-threaded build, since the port's mutex
cannot be taken there otherwise. Tune
it with `WOLFSSL_ELS_PKC_TIMEOUT_MS`, `WOLFSSL_ELS_PKC_IRQ_PRIO`, and
`WOLFSSL_ELS_PKC_SPIN_US` - the last is how long a completion is spun for
before the thread sleeps, and zero never spins.

**Offload state lives in the caller's object.** A hash keeps its ELS state in
the same `wc_Sha256`/`wc_Sha512` fields the software implementation would
have used, and a CMAC in the `Cmac` ones, so nothing is allocated, a struct
copy duplicates a context correctly, and the port needs neither the copy nor
the free crypto-callback hook. It also means such a context has to be
finished before the last `wolfCrypt_Cleanup()`: with the device gone, wolfCrypt
carries on in software from the engine's state, and a hash returns a wrong
digest.

ELS takes a 32-byte ECDSA digest, so a longer one is truncated and a shorter
one zero-extended, as FIPS 186-4 6.4 does for a 256-bit order. A SHA-1 or
SHA-384 signature with a slot key therefore stays on ELS. ELS draws its own
nonce, so an RFC 6979 or set-k signature with a slot key fails with
`BAD_STATE_E`.

`wc_ecc_check_key()` on a slot key checks its public point, if it has one, in
software and that the slot holds a key of the referenced class. A signing slot
with a public point also signs and verifies a fixed digest, which shows the
two belong together; a key agreement slot cannot sign and gets the slot check
only.

`wolfSSL_CTX_check_private_key()` on a slot key loaded with
`wolfSSL_CTX_use_PrivateKey_Id()` runs the same signing test against the
certificate's public key. A key agreement slot always fails that check, since
nothing can show it matches the certificate.

**What the hardware declines**, so it runs in software instead: AES-192 (no
ELS key size), any trailing partial block, and an AES-GCM IV other than 12
bytes. A key in a slot has no software copy, so with one a partial block
fails with `BAD_LENGTH_E` and such an IV with `BAD_FUNC_ARG`.

**ECDH is not offloaded at all.** ELS deposits the agreed secret in a key
slot, which cannot be read back, while the wolfCrypt ECDH callback has to hand
a buffer to its caller - so the callback declines and software answers. A slot
key fails there with `ECC_BAD_ARG_E`, since its `ecc_key` holds only the
public point. An in-slot agreement would need `mcuxClEls_EccKeyExchange_Async`
exposed through a key store operation, which this port does not yet do, so a
slot generated as `WC_ELSPKC_KEY_ECC_DH` has no consumer here yet.

`wc_KeyStore_Derive()` drives the SP800-108 CMAC KDF only, as
`WC_KDF_TYPE_NONE`, from a `WC_ELSPKC_KEY_CKDF` source, in either of the two
sizes an ELS slot key can have - pass 16 or 32 bytes as `keySz`, or 0 for the
128-bit default. A 256-bit key spans the slot pair, so the reference must name
the first of two free slots, and a `WC_ELSPKC_KEY_ECC_SEED` target must be 256
bits, which 0 selects for it.

**The PKC uses the ELS DRBG where 128 bits are enough.** That is the ELS
DRBG's security strength on this part, and `mcuxClEcc_Sign` refuses P-384 and
P-521 with `RNG_ERROR` when given it - a failure that names the random source
rather than the curve. Signatures on curves over 256 bits and RSA-4096 private
operations therefore take a 256-bit CTR_DRBG, instantiated once and then kept.
Neither engine accepts a nonce from the caller, so an RFC 6979 or
`wc_ecc_sign_set_k()` signature stays in software. A plain
`wc_GenerateRandom()` is a different path and does reach the ELS DRBG
directly. The PKC workarea is a fixed hardware region shared by every PKC
consumer, which is why PKC work runs under the same lock as ELS.

**Key store permissions are per-purpose.** `uaes` and `ucmac` are separate
permission bits, so a slot holding both needs one reference per class, and
`wrpok` is set at creation and cannot be added later - a key not made
exportable can never leave. A generated key's public point is available only
at the moment of generation; the hardware will not hand it back afterwards.
An imported key whose container lacks the permission of the reference's
class is deleted again, and the import fails with `BAD_STATE_E`. Delete and
export refuse a reference whose class the slot's key does not carry, so a
stale reference cannot destroy a key that has since reused its slot.

**Two derivation rules the hardware enforces.** The ELS mixes the requested
property word into every CKDF, so the same parent and derivation data give a
different key when the protection bits or `wrpok` differ (`kactv` makes no
difference). A derived key therefore takes its privileged and secure bits from
its parent, as NXP's own recipes do, and a seeded key generation keeps the
seed's. And only the die unique key in slot 0 may parent a wrap-capable KWK:
deriving one from any other key trips the tamper controller, so
`wc_KeyStore_Derive()` refuses it with `BAD_STATE_E`. An unwrap-only KWK
(`WC_KEYSTORE_ATTR_UNWRAP_ONLY`) derives from any `WC_ELSPKC_KEY_CKDF` source.

**EdgeLock 2GO.** Keys provisioned through NXP's EdgeLock 2GO service descend
from `NXP_DIE_EL2GOOEM_MK_SK`, which the boot ROM leaves in slots 4 and 5 only
when secure boot is enabled (RW61x user manual UM11865, section 12.11, table
99). The port carries no EdgeLock 2GO code. An application derives the import
keys from that slot with `wc_KeyStore_Derive()`, checks each secure object's
CMAC with a slot bound through `wc_ElsPkc_CmacUseSlot()`, and unwraps the key
container with `wc_KeyStore_ImportWrapped()`; since the port copies the
parent's protection bits, the keys come out identical to those of NXP's RW61x
driver. A P-256 key arrives as a `WC_ELSPKC_KEY_ECC_SEED` holding the private
scalar, and `wc_ElsPkc_EccKeyGenFromSeed()` turns it into a key pair in the
same slots and returns the public point; the ELS marks the result
wrap-exportable by itself. If loading that point fails, the seed is already
consumed and the pair stays in the slots without it. The derivation data and
the secure object format are in NXP's EdgeLock 2GO agent,
https://github.com/NXP/el2go-agent.

### Vendor library

The port depends on NXP's CLNS library, `els_pkc`, which ships as an
MCUXpresso SDK component and is published at
<https://github.com/NXP/els_pkc>. wolfSSL neither builds nor vendors it: the
port calls into CLNS and the application links it, the same arrangement the
SE050 port uses. A library built with this port therefore carries unresolved
`mcuxCl*` references by design.

`els_pkc` is under NXP's proprietary `LA_OPT_Online Code Hosting` license,
not an open source license, and its clause 3.7 forbids subjecting it to a
license requiring source disclosure. Fetch it at build time; do not copy it
into a wolfSSL tree.

### Building

- **Zephyr.** The wolfSSL Zephyr module compiles the port like every other
  wolfCrypt port and turns it on with `CONFIG_WOLFSSL_ELS_PKC=y`, alongside
  `CONFIG_MCUX_ELS_PKC=y` for the vendor headers. When a settings file is
  supplied through `CONFIG_WOLFSSL_SETTINGS_FILE`, the feature Kconfigs do
  not apply and `WOLFSSL_ELS_PKC` has to be defined in that file instead.
- **MCUXpresso SDK / autoconf.** `--with-els-pkc=PATH` and
  `--with-mcux-sdk=PATH`. See
  [IDE/MCUEXPRESSO/RW612](../../../IDE/MCUEXPRESSO/RW612) for the worked
  setup, the compiler flags that matter, a known-good `user_settings.h`, and
  the run-time API.

Everything in the port is gated on `WOLFSSL_ELS_PKC`. Without that macro the
file compiles to an empty translation unit and reaches no vendor header,
which is why it can sit in the build unconditionally. It also means a
mis-wired build succeeds with the port silently absent, so verify by symbol
rather than by object file:

```sh
nm src/.libs/libwolfssl.a | grep wc_ElsPkc
```

## NXP S32K3 HSE

The Hardware Security Engine (HSE-B) is the security subsystem on NXP S32K3
automotive Cortex-M7 microcontrollers, accessed by the host core over
Messaging Unit (MU) channels. The port lives under
`wolfcrypt/src/port/nxp/s32k3_hse/` and integrates through wolfCrypt's
Crypto Callback (`WOLF_CRYPTO_CB`) interface.

### Supported hardware

Verified on real silicon:

- S32K344 (NXP S32K3X4EVB-T172): Bare-metal, IRQ-driven MU0+MU1 -- 2.55.0
- S32K388 (NXP S32K388EVB-Q289): FreeRTOS (6-task stress), polling MU0+MU1 --
  2.49.0

### What is offloaded

This port provides the MU0/MU1 transport layer (with FIFO ticket-locked
channel and stream pools, 32-byte D-cache-safe DMA bounce buffers, optional
DMA-window validation, and D-flash interlocks) plus hardware RNG/SEED,
SHA-256, AES (CBC, ECB, GCM), and AES-CMAC offload:

- **`WC_ALGO_TYPE_SEED` (default):** Seeds and reseeds wolfSSL's Hash-DRBG
  (`WC_RNG`) from HSE. `WC_DEFAULT_RNG_CLASS` defaults to `PTG.3`
  (AIS-31 / SP 800-90B: prediction resistance enabled, reseeded from the
  hardware TRNG every 16 bytes) and can be overridden in `user_settings.h` to
  `WC_HSE_RNG_CLASS_DRG4_NUM` (reseed per call) or `WC_HSE_RNG_CLASS_DRG3_NUM`
  (fastest, prediction resistance disabled). Note: when `WOLFSSL_S32K3_SHA` is
  active (default), `WC_RNG` forwards its internal Hash-DRBG SHA-256 operations
  through `drbg->devId` to HSE (adding MU round trips and a dependency on HSE
  SHA-256 availability); define `WOLFSSL_S32K3_TRNG` alone to keep Hash-DRBG
  hashing in software, or `WOLFSSL_S32K3_RNG_DIRECT` to bypass Hash-DRBG.
- **`WC_ALGO_TYPE_RNG` (opt-in):** Define `WOLFSSL_S32K3_RNG_DIRECT` to route
  `wc_RNG_GenerateBlock()` directly to HSE instead of wolfSSL's Hash-DRBG.
- **`WC_ALGO_TYPE_HASH` (SHA-256, default):** Offloads `wc_Sha256` streaming
  and one-shot hashing (`WOLFSSL_S32K3_SHA`, enabled automatically unless
  `NO_SHA256` is set). Multi-update contexts export/import HSE stream state
  between calls so streams are never held across updates, while single-call
  finalizations take HSE's `ONE_PASS` fast path.
- **`WC_ALGO_TYPE_CIPHER` / `WC_ALGO_TYPE_SETKEY` (AES, default):** Offloads
  AES-128 and AES-256 CBC (`HAVE_AES_CBC`), ECB (`HAVE_AES_ECB`), and GCM
  (`HAVE_AESGCM`) via `WOLFSSL_S32K3_AES` (enabled automatically unless
  `NO_AES` is set, or `WC_HSE_NO_ALLOC` is combined with multi-threaded
  D-cache management). Offload applies only to `Aes` objects created with
  `wc_AesInit_Id()` and a 7-byte HSE key `id[]` (AES-192 runs in software for
  imported keys and is rejected for `SKIP_IMPORT`; plain `wc_AesInit()` runs
  in software). Keys can be imported into HSE RAM slots on `wc_AesSetKey()` or
  bound to pre-provisioned NVM/RAM slots (`WC_HSE_CTRL_SKIP_IMPORT`). Optional
  one-time catalog/MU provisioning helpers are provided in `hse_provision.c` /
  `hse_provision.h`.
- **`WC_ALGO_TYPE_CMAC` (AES-CMAC, when `WOLFSSL_CMAC` or `HAVE_CMAC_KDF` is
  enabled):** Offloads AES-128/192/256 streaming CMAC (with stream context
  export/import), one-shot CMAC, and Fast CMAC (`HSE_SPT_FAST_CMAC`, for
  messages up to `WC_HSE_FAST_CMAC_MAX_SIZE` bytes when `WOLFSSL_HASH_KEEP` is
  enabled) via `WOLFSSL_S32K3_CMAC` (auto-enabled unless `NO_AES`,
  `WC_HSE_NO_ALLOC`, or `WOLFSSL_NO_AES_KEY_SET_CHECK` is set; `WOLFSSL_CMAC`
  or `HAVE_CMAC_KDF` must be defined in `user_settings.h`). Applies only to
  `Cmac` objects initialized with `wc_InitCmac_Id()` and a 7-byte HSE key
  `id[]`; plain `wc_InitCmac_ex()` runs in software (define
  `WOLFSSL_AES_DIRECT` alongside `WOLFSSL_CMAC` for software fallback and
  `wc_AesCmacGenerate_ex()` / `wc_AesCmacVerify_ex()`).
- **`WC_ALGO_TYPE_PK` / `WC_ALGO_TYPE_EXPORT_KEY` (ECC / ECDH, when `HAVE_ECC`
  is enabled):** Offloads NIST P-256 and P-521 ECDSA sign/verify, keypair
  generation (software + import by default, or HSE-native with
  `WOLFSSL_S32K3_ECC_NATIVE_KEYGEN`), public/private key import (`SetKey`),
  public key export (`ExportKey`), and optional HSE key-handle ECDH
  (`WOLFSSL_S32K3_ECDH` + `WC_RETURN_ECDH_HSE_KEY_HANDLE`) via
  `WOLFSSL_S32K3_ECC`.
- **`WC_ALGO_TYPE_PK` / `WC_ALGO_TYPE_EXPORT_KEY` (RSA, unless `NO_RSA`):**
  Offloads raw `NO_PADDING` RSA modular exponentiation via CryptoCB
  (`WC_PK_TYPE_RSA`, leaving PKCS#1 v1.5 / OAEP / PSS padding and unpadding in
  wolfCrypt), keypair generation (software + import by default, or HSE-native
  with `WOLFSSL_S32K3_RSA_NATIVE_KEYGEN`), public/private key import
  (`SetKey`), public key export (`ExportKey`), and direct pre-hashed
  RSASSA-PKCS1-v1.5 sign/verify HAL APIs (`wc_HSE_RsaSign*`,
  `wc_HSE_RsaVerify*`, `wc_s32k3_rsa_verify_wrapper*`) via `WOLFSSL_S32K3_RSA`.
- **`WC_ALGO_TYPE_SHE` (SHE, when `WOLFSSL_SHE` + AES-CBC/CMAC/direct are
  enabled):** Offloads `SHE_LOAD_KEY` (`WC_SHE_GENERATE_M4M5`) and `SHE_GET_ID`
  (`WC_SHE_GET_UID`), plus extended 6-bit FID / group (0-4) M1-M3 generation
  via `WOLFSSL_S32K3_SHE`. An optional pure-software source-side callback for
  off-device M1-M5 generation is provided in `s32k3_she_source_cb.c` /
  `s32k3_she_source_cb.h`.
- **Per-tuple runtime selection:** Registering the umbrella device also
  registers six RNG child devIds covering `{DRG3, DRG4, PTG3} x {MU0, MU1}`
  and two SHA child devIds covering `{MU0, MU1}`.

### Building and required NXP headers

There is no autoconf/CMake option for S32K3 HSE; add the port sources to
your embedded project alongside wolfCrypt core sources (compile both
`hse_mu_st.c` and `hse_mu_mt.c`, or only the one matching your
`SINGLE_THREADED` / `WC_HSE_SINGLE_THREADED` mode):

- `wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_dma.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_mu_st.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_mu_mt.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_rng.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_rng_api.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_hash.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_aes.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_cmac.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_ecc.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_ecdh.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_rsa.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_she.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_pk.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_keys.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_cryptocb.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_util.c`
- `wolfcrypt/src/port/nxp/s32k3_hse/hse_provision.c` (optional manufacturing
  provisioning)
- `wolfcrypt/src/port/nxp/s32k3_hse/s32k3_she_source_cb.c` (optional off-device
  SHE M1-M5 generator)

Define `WOLFSSL_S32` and `WOLFSSL_S32K3` in `user_settings.h` and provide
include paths for the required NXP headers (`CPU_S32K388` is detected
automatically from the BSP/compiler defines to select S32K388 headers over the
default S32K344 headers):

- HSE interface: `hse_interface.h` (overridable via
  `WC_HSE_PORT_INCLUDE_HEADERS_HSE_INTERFACE`, plus
  `WC_HSE_PORT_INCLUDE_HEADERS_HSE_MU` for custom MU headers)
- Device MU/FLASH registers: `S32K344_MU.h` / `S32K388_MU.h` and
  `S32K344_FLASH.h` / `S32K388_FLASH.h` (overridable via
  `WC_HSE_PORT_INCLUDE_HEADERS_S32K_MU`, `_S32K_FLASH`)
- RTD peripheral headers: `Cache_Ip.h` (unless both `WC_HSE_CACHE_CLEAN` and
  `WC_HSE_CACHE_INVALIDATE` are user-defined, or
  `WC_HSE_DISABLE_CACHE_MANAGEMENT` is set), `IntCtrl_Ip.h` (unless
  `WC_HSE_DISABLE_IRQ`), `CDD_Uart.h` or `Lpuart_Uart_Ip.h` (only with
  `WOLFSSL_S32K3_PRINTF`), and `Rtc_Ip.h` (only with `WOLFSSL_S32K3_RTC`).

#### Toolchain porting (non-GCC compilers)

Default compiler intrinsics and attributes in `hse_port.h` assume GCC/Clang
(ARM GCC on Cortex-M7). For other toolchains (IAR, GHS, Arm Compiler), override
the `#ifndef`-guarded shims in `user_settings.h`:
`WC_HSE_ALIGNED(n)`, `WC_HSE_NC_ATTR` (and `WC_HSE_NC_SECTION`),
`WC_HSE_BARRIER_DSB()`, `WC_HSE_BARRIER_ISB()`, `WC_HSE_MEMORY_BARRIER()`,
`WC_HSE_IRQ_SAVE_DISABLE(v)`, and `WC_HSE_IRQ_RESTORE(v)`.

### Forced settings and device registration

Defining `WOLFSSL_S32` and `WOLFSSL_S32K3` automatically sets:
`WOLF_CRYPTO_CB`, `WOLF_CRYPTO_CB_CMD`, `WOLF_CRYPTO_CB_FREE`,
`WOLFSSL_CRYPT_HW_MUTEX 1`, `MAX_CRYPTO_DEVID_CALLBACKS 16`,
`USE_WOLF_STRCASECMP`, `SINGLE_STREAM_HSE`, and `WC_USE_DEVID 9`
(`WOLFSSL_S32_DEVID`, unless `WC_NO_DEFAULT_DEVID` is defined). When no
individual `WOLFSSL_S32K3_*` algorithm gate is defined explicitly, it also
auto-enables `WOLFSSL_S32K3_TRNG` (unless `WC_NO_RNG` is defined),
`WOLFSSL_S32K3_SHA` (unless `NO_SHA256` or `WC_HSE_NO_ALLOC` is defined),
`WOLFSSL_S32K3_AES` (unless `NO_AES`, `WOLFSSL_NO_AES_KEY_SET_CHECK`, or
`WC_HSE_NO_ALLOC` with multi-threaded D-cache management is set),
`WOLFSSL_S32K3_CMAC` (when `WOLFSSL_CMAC` or `HAVE_CMAC_KDF` is defined in
`user_settings.h` and none of `NO_AES`, `WC_HSE_NO_ALLOC`, or
`WOLFSSL_NO_AES_KEY_SET_CHECK` is defined), `WOLFSSL_S32K3_ECC` (when
`HAVE_ECC` is defined and none of `WC_HSE_NO_ALLOC`, `NO_ECC_DHE`, or
`WOLF_CRYPTO_CB_ONLY_ECC` is defined), `WOLFSSL_S32K3_RSA` (unless `NO_RSA`,
`WC_HSE_NO_ALLOC`, `WOLF_CRYPTO_CB_ONLY_RSA`, or `WOLFSSL_NO_RSA_SW` is
defined), and `WOLFSSL_S32K3_SHE` (when `WOLFSSL_SHE`, AES-CBC, CMAC or
`HAVE_CMAC_KDF`, and an AES-direct mode are enabled and neither
`NO_WC_SHE_IMPORT_M123` nor `WC_HSE_NO_ALLOC` is defined; also defines
`WC_HSE_CATALOG_SHE` unless `WC_HSE_NO_CATALOG_SHE` is set).
Whenever `WOLFSSL_S32K3_SHA` is
active, `WOLF_CRYPTO_CB_COPY` and `WOLFSSL_NO_HASH_RAW` are also forced.
Whenever `WOLFSSL_S32K3_AES` is active, `WOLF_CRYPTO_CB_SETKEY` and
`WOLF_PRIVATE_KEY_ID` are forced (and `WOLFSSL_NO_AES_KEY_SET_CHECK` is
rejected at compile time). Whenever `WOLFSSL_S32K3_CMAC` is active,
`WOLF_PRIVATE_KEY_ID` is forced (and both `WC_HSE_NO_ALLOC` and
`WOLFSSL_NO_AES_KEY_SET_CHECK` are rejected with `#error` at compile time;
`WOLFSSL_CMAC` or `HAVE_CMAC_KDF` must be defined in `user_settings.h` before
`settings.h` includes `hse_settings.h`; also define `WOLFSSL_AES_DIRECT` for
software fallback and `wc_AesCmacGenerate_ex()`/`wc_AesCmacVerify_ex()`).
Whenever `WOLFSSL_S32K3_SHE` is active, `WOLFSSL_SHE_EXTENDED` and
`WOLF_PRIVATE_KEY_ID` are forced (and `NO_WC_SHE_LOADKEY_TEST` is defined when
`WC_USE_DEVID` is set without `WC_TEST_SHE_LOADKEY_ID`); explicitly defining
`WOLFSSL_S32K3_SHE` also defines `WC_HSE_CATALOG_SHE` (and suppresses other
auto-enabled offloads only if SHE's dependencies are satisfied, so legacy
catalog-only `WOLFSSL_S32K3_SHE` builds without `WOLFSSL_SHE` retain other
offloads; new configs should define `WC_HSE_CATALOG_SHE` directly). Explicit
`WOLFSSL_S32K3_SHE` fails at compile time with `#error` if `HSE_SPT_SHE` is
absent from the HSE firmware headers, whereas auto-enabled SHE silently
disables `WC_S32_CRYPTOCB_SHE`.
Whenever `WOLFSSL_S32K3_RSA` is active, `WOLF_CRYPTO_CB_SETKEY`,
`WOLF_CRYPTO_CB_EXPORT_KEY`, and `WOLF_PRIVATE_KEY_ID` are forced. Defining any
individual algorithm gate (including `WOLFSSL_S32K3_RSA`) clears
`WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS` so only the explicitly named gate(s) are
enabled (combining explicit `WOLFSSL_S32K3_RSA` with `NO_RSA` disables RSA and
does not re-enable other offloads). In addition, defining
`WOLFSSL_S32K3_PRINTF` maps `XPRINTF` to `wc_s32k3_printf` whenever `XPRINTF`
is not already defined by the application.

By default `wolfCrypt_Init()` does **not** auto-register the HSE device;
applications must register it (checking return codes) and pass an HSE devId
to `wc_InitRng_ex()` so `WC_ALGO_TYPE_SEED` routes to HSE:

```c
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_cryptocb.h>

WC_RNG rng;
byte   buf[32];
int    ret;

ret = wolfCrypt_Init();
if (ret != 0) {
    return ret;
}
ret = wc_S32K3_CryptoCb_RegisterDevice(WOLFSSL_S32_DEVID);
if (ret != 0) {
    /* e.g. WC_HW_E if HSE_STATUS_INIT_OK is not set (see HSE_INIT_TIMEOUT) */
    return ret;
}
ret = wc_InitRng_ex(&rng, NULL, WOLFSSL_S32_DEVID);
if (ret == 0) {
    ret = wc_RNG_GenerateBlock(&rng, buf, sizeof(buf));
    wc_FreeRng(&rng);
}
```

- Plain `wc_InitRng(&rng)` passes `INVALID_DEVID` and does **not** invoke the
  HSE CryptoCB. On bare-metal builds with `NO_DEV_RANDOM`, an unregistered
  devId fails closed (`WC_HW_E` / `RNG_FAILURE_E`); without `NO_DEV_RANDOM`,
  `wc_GenerateSeed()` may fall back to another platform seed source.
- Because `hse_settings.h` sets `WC_USE_DEVID` to `WOLFSSL_S32_DEVID`,
  `wolfcrypt_test()`, benchmarks, and `wc_rng_new()` require the device to be
  registered first (explicitly as above, or by defining
  `WOLFSSL_S32K3_AUTO_REGISTER` so `wolfCrypt_Init()` registers it and
  `wolfCrypt_Cleanup()` unregisters it). Note: `wolfCrypt_Init()` always calls
  `wc_HSE_Init()` (with or without `WOLFSSL_S32K3_AUTO_REGISTER`) and latches
  `BAD_STATE_E` if HSE is not yet ready, so set `HSE_INIT_TIMEOUT > 0` if
  `wolfCrypt_Init()` may run before HSE firmware raises `HSE_STATUS_INIT_OK`.
  Calling
  `wc_S32K3_CryptoCb_RegisterDevice(WOLFSSL_S32_DEVID)` when the umbrella devId
  is already registered (for example after `WOLFSSL_S32K3_AUTO_REGISTER`)
  returns `ALREADY_E` and leaves the existing registration and child devIds
  intact and usable.

#### SHA-256 offload usage and lifecycle

With `WOLFSSL_S32K3_SHA` enabled (default unless `NO_SHA256` is set), plain
`wc_InitSha256()` selects `WC_USE_DEVID` (`WOLFSSL_S32_DEVID` ->
`WC_DEFAULT_SHA_MU`), or pass `WOLFSSL_S32K3_DEVID_SHA_MU0` / `_MU1` explicitly
to `wc_InitSha256_ex()`:

```c
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_cryptocb.h>

wc_Sha256 sha;
byte      digest[WC_SHA256_DIGEST_SIZE];
int       ret;

ret = wc_InitSha256_ex(&sha, NULL, WOLFSSL_S32_DEVID);
if (ret == 0) {
    ret = wc_Sha256Update(&sha, msg, msgLen);
    if (ret == 0) {
        ret = wc_Sha256Final(&sha, digest);
    }
    wc_Sha256Free(&sha);
}
```

- **Heap cost and lifetime:** Messages `< 64` bytes stay in `sha.buffer` and
  finalize via HSE `ONE_PASS` with zero per-context heap allocation (and
  without claiming a streaming slot). On the first full 64-byte block (and on
  every `wc_Sha256Copy()` / `wc_Sha256GetHash()` of a streamed context), the
  port allocates a `wc_HSE_Context_t` plus
  `WC_MAX_STREAMING_CONTEXT_SIZE` (372 B) to persist HSE's exported stream
  state across updates; each streaming update performs Import + Update + Export
  round trips (requiring `HSE_SPT_STREAM_CTX_IMPORT_EXPORT` in the HSE
  interface header) so hardware stream slots are never held idle. Call
  `wc_Sha256Final()` or `wc_Sha256Free()` on every active HSE-backed SHA-256 /
  HMAC context **before** `wc_S32K3_CryptoCb_UnRegisterDevice()` or
  `wolfCrypt_Cleanup()` so `devCtx` is zeroized and freed cleanly. If a
  non-NULL `heap` hint is passed to `wc_InitSha256_ex()`, it must remain valid
  after `WC_TIMEOUT_E` until the quarantined channel is reclaimed (including
  after `wc_Sha256Free()`).
- **Fail-closed error handling (no SW fallback):** HSE, acquisition, or
  allocation errors return `WC_HW_E`, `WC_TIMEOUT_E`, `MEMORY_E`, or
  `BUFFER_E`. Any failed `wc_Sha256Update()` invalidates the context so
  subsequent `Update`/`Final` calls fail closed with `WC_HW_E` instead of
  returning a truncated digest. A failed `wc_Sha256Final()` leaves the
  buffered/exported context intact so the caller may either retry `Final`
  (once HSE recovers) or release it with `wc_Sha256Free()`.
- **Offloaded vs. software/disabled entry points:** `wc_Sha256Update`,
  `wc_Sha256Final`, `wc_Sha256Copy`, `wc_Sha256GetHash`, and `wc_Sha256Free`
  (plus HMAC/HKDF/TLS SHA-256 on an HSE devId) route to HSE.
  `WOLFSSL_NO_HASH_RAW` is forced because HSE keeps intermediate state in
  opaque exported blobs rather than `sha256->digest[]`; direct callers must not
  call `wc_Sha256FinalRaw()` on an HSE-backed context. SHA-224 and other
  non-SHA-256 digests remain in software. Because `WOLFSSL_NO_HASH_RAW`
  disables `Hmac_UpdateFinal_CT` for legacy TLS 1.0-1.2 MAC-then-encrypt CBC
  suites (and HSE streaming updates add per-block MU round trips), prefer AEAD
  suites (TLS 1.3 or AES-GCM/CCM), enable `HAVE_ENCRYPT_THEN_MAC`, or keep
  SHA-256 in software (e.g., define `WOLFSSL_S32K3_TRNG` explicitly) when
  serving MAC-then-encrypt CBC-SHA256 connections.
- **`WC_HSE_NO_ALLOC` behaviour:** `WOLFSSL_S32K3_SHA` is incompatible with
  `WC_HSE_NO_ALLOC` because streaming SHA allocates per-context state and
  bounces port-owned outputs (`hashLen` and 372-byte stream contexts) for
  timeout safety. `WOLFSSL_S32K3_SHA` is not auto-enabled when `WC_HSE_NO_ALLOC`
  is defined, and forcing both triggers a compile-time `#error`.

#### AES offload usage and provisioning

With `WOLFSSL_S32K3_AES` enabled (auto-enabled by default; existing projects
must compile `hse_aes.c` and `hse_keys.c` or define `NO_AES` or an explicit
`WOLFSSL_S32K3_*` gate), HSE offload applies only to `Aes` objects
initialized with `wc_AesInit_Id()` / `wc_AesNew_Id()` on `WOLFSSL_S32_DEVID`
with a 7-byte (`WC_HSE_ID_MIN_LEN`) key descriptor and successfully keyed via
`wc_AesSetKey()` or `wc_S32K3_AesSetKey_HSE*()` after device registration.
Plain `wc_AesInit()` (`idLen == 0`) runs in software; any non-zero
`idLen != WC_HSE_ID_MIN_LEN` fails closed with `BAD_FUNC_ARG`. Direct port
helpers (`wc_HSE_IdSetFlags()`, `wc_S32K3_AesSetKey_HSE*()`,
`wc_HSE_EraseKey*()`, and `hse_provision.h` APIs) require defining
`WC_HSE_PUBLIC` / `WOLFSSL_S32K3_HSE_PUBLIC` (hidden by default):

```c
/* IMPORT example (requires WC_HSE_PUBLIC for wc_HSE_IdSetFlags): */
byte id[WC_HSE_ID_MIN_LEN] = {
    WC_HSE_KEY_CATALOG_ID_RAM, 0, 0, 0, 0, 0, WC_HSE_CTRL_IMPORT
};
wc_HSE_IdSetFlags(id, WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT);
wc_AesInit_Id(&aes, id, sizeof(id), NULL, WOLFSSL_S32_DEVID);
wc_AesSetKey(&aes, key, 16, iv, AES_ENCRYPTION);
wc_AesCbcEncrypt(&aes, ct, pt, sz);
wc_AesFree(&aes);

/* SKIP_IMPORT example (pre-provisioned NVM/RAM slot; fails closed if unreg): */
id[WC_HSE_ID_CATALOG] = WC_HSE_KEY_CATALOG_ID_NVM;
id[WC_HSE_ID_CTRL]    = WC_HSE_CTRL_SKIP_IMPORT;
wc_AesInit_Id(&aes, id, sizeof(id), NULL, WOLFSSL_S32_DEVID);
wc_AesSetKey(&aes, NULL, 16, iv, AES_ENCRYPTION); /* CBC, ECB, or 1-shot GCM */
```

- **7-byte `id[]` layout:** `[0]` `WC_HSE_ID_CATALOG` (`ROM`/`NVM`/`RAM`),
  `[1]` `WC_HSE_ID_GROUP`, `[2]` `WC_HSE_ID_SLOT`, `[3]` `WC_HSE_ID_MU`
  (`0..WC_HSE_NUM_MU_INSTANCES-1`; AES uses the umbrella devId and selects MU
  per object), `[4..5]` little-endian 16-bit `WC_HSE_KF_*` usage flags (set
  via `wc_HSE_IdSetFlags()`), and `[6]` `WC_HSE_ID_CTRL`:
  - `WC_HSE_CTRL_IMPORT` (`0x00`): requires the RAM catalog (`BAD_FUNC_ARG` on
    NVM/ROM for all key sizes to prevent accidental persistent key erasure).
    `wc_AesSetKey()` erases and imports the AES-128/256 key into the HSE RAM
    slot, sets `WC_HSE_CTRL_SW_KEY`, and returns `CRYPTOCB_UNAVAILABLE` so
    wolfCrypt also builds a software schedule for non-offloaded modes (CTR,
    CCM, CFB, OFB, AES-192, `WOLFSSL_AESGCM_STREAM`, GCM AAD
    `> WC_HSE_AEAD_CHUNK_SIZE`, or non-standard GCM tag lengths under
    `WC_AES_GCM_ALLOW_NONSTANDARD_TAG_LENGTH`). Re-keying an `IMPORT` object
    to AES-192 via `wc_AesSetKey()` detaches `devCtx` and falls back to
    software while preserving the HSE RAM slot until overwritten or explicitly
    erased. Direct
    `wc_S32K3_AesSetKey_HSE[_ex]()` wipes all prior software key state
    (`key`, `devKey`, `tmp`, `left`, `gcm`, streaming-GCM state, `tagLen`, and
    `WC_HSE_CTRL_SW_KEY`) before touching HSE, leaving the object HSE-only
    (like `SKIP_IMPORT`: CTR/CCM/CFB/OFB/streaming GCM return `MISSING_KEY`,
    GCM AAD `> WC_HSE_AEAD_CHUNK_SIZE` returns `BAD_LENGTH_E`, non-standard tag
    lengths return `BAD_FUNC_ARG`; use `wc_AesSetKey()` when software fallback
    is needed). Passing AES-192 to `wc_S32K3_AesSetKey_HSE[_ex]()` on an
    `IMPORT` object performs a best-effort erase of any prior RAM slot, frees
    `devCtx`, sets `keylen = 0`, and returns `CRYPTOCB_UNAVAILABLE` (leaving
    the object unkeyed). Use distinct RAM slots per live
    `IMPORT` object (sharing a slot overwrites it on import); `wc_AesFree()` /
    `wc_s32k3_aes_free()` releases `devCtx` while preserving the HSE RAM slot
    so keys persist across object lifetimes (and for subsequent `SKIP_IMPORT`
    reuse). Call `wc_HSE_EraseKey[_ex]()` explicitly when scrubbing an HSE RAM
    slot is required.
  - `WC_HSE_CTRL_SKIP_IMPORT` (`0x01`): binds a pre-provisioned HSE slot (RAM,
    NVM, or SHE) in zero HSE calls without importing, querying `GET_KEY_INFO`,
    or building a software schedule (caller `key` bytes are ignored; requested
    `keylen` must be 128 or 256 bits, and HSE enforces slot presence, key type,
    and usage flags when a cipher runs; call `wc_HSE_GetKeyBitLen[_ex]()`
    explicitly if upfront slot inspection is needed). Always verify
    `wc_S32K3_CryptoCb_RegisterDevice()` succeeded and
    prefer `wc_AesSetKey(&aes, NULL, keyLen, iv, AES_ENCRYPTION)` or direct
    `wc_S32K3_AesSetKey_HSE(&aes, NULL, keyLen, iv)` (both work for CBC, ECB,
    and one-shot GCM and fail closed if `WOLFSSL_S32_DEVID` is unregistered;
    `wc_AesGcmSetKey()` requires a non-NULL dummy pointer, which would silently
    install in software if the device were unregistered).
    `aes->rounds` remains `0` so `keyInstalled` and `gcmKeySet` stay `0` and
    software-only modes (CTR, CCM, CFB/CFB1/CFB8, OFB, `WOLFSSL_AESGCM_STREAM`)
    fail closed (`MISSING_KEY` / `BAD_LENGTH_E`). `wc_AesFree()` leaves the
    pre-provisioned HSE slot intact. `WOLFSSL_NO_AES_KEY_SET_CHECK` disables
    `WOLFSSL_S32K3_AES` auto-enable and triggers `#error` if
    `WOLFSSL_S32K3_AES` is forced.
- **Modes, ECB-backed APIs, chunking, tags, and `WC_HSE_NO_ALLOC`:** Offloaded
  CBC and ECB enforce block-multiple lengths (`BAD_LENGTH_E` otherwise) and
  chunk payloads at `WC_HSE_CBC_CHUNK_SIZE` / `WC_HSE_ECB_CHUNK_SIZE` (default
  `1792U`); multi-chunk CBC wipes completed `out[0..offset)` and restores
  `aes->reg` on non-timeout failure (in-place `in == out` callers must
  re-supply input before retrying; on timeout `aes->reg` is not rewritten while
  HSE may still read it). Raw `wc_HSE_AES_ECB*` HAL entry points are compiled
  only when `HAVE_AES_ECB` or `WOLFSSL_AES_DIRECT` is enabled. KeyWrap/KeyUnWrap
  (when `HAVE_AES_ECB` is set) and `wc_AesEncryptDirect()` /
  `wc_AesDecryptDirect()` (under `WC_AES_DIRECT_CRYPTO_CB`) also route through
  HSE ECB on HSE-bound objects, including `SKIP_IMPORT` keys, at one HSE request
  per 16-byte block.
  Direct HAL `wc_HSE_ImportAesKey*()` pre-erases RAM slots only (NVM slots are
  not pre-erased).
  One-shot GCM acquires an HSE stream slot and an MU channel, chunks payloads
  at `WC_HSE_AEAD_CHUNK_SIZE`, bounds bounce AAD to `WC_HSE_AEAD_CHUNK_SIZE`,
  enforces `WOLFSSL_MIN_AUTH_TAG_SZ` (default `12`) across both CryptoCB and
  direct HAL entry points, and zeroizes `out` on any non-timeout decrypt error
  (including zero-copy `_native` HAL paths; on a multi-chunk decrypt timeout,
  already-completed prefix chunks `out[0..offset)` are zeroized while the
  in-flight chunk stays untouched/HSE-owned until channel reclaim).
  `WOLFSSL_S32K3_AES` with `WC_HSE_NO_ALLOC` requires `WC_HSE_ZERO_COPY_ENABLED`
  and `WC_HSE_DISABLE_CACHE_MANAGEMENT` (bounce paths are compiled out, and
  strict 32B cache alignment rejects 16B IVs, AES-128 keys, and <=16B GCM tags
  in place; incompatible combinations are rejected at compile time). Note that
  `WC_HSE_NO_ALLOC`
  compiles out payload bounce (`_alloc`) paths, while `WOLFSSL_S32K3_AES` still
  allocates the per-object `devCtx` and small port-owned `hseKeyInfo_t` bounce
  buffers (unlike `WOLFSSL_S32K3_SHA`, which is rejected under `WC_HSE_NO_ALLOC`
  because streaming SHA also bounces 372-byte stream contexts). Through the
  wolfCrypt API under zero-copy / `WC_HSE_NO_ALLOC`, the `Aes` object
  (`aes->reg` holds the CBC IV), the `IMPORT` key buffer, and the GCM
  `iv`/`AAD`/`tag`/`in`/`out` buffers must all lie inside
  `[WC_HSE_DMA_REACHABLE_BASE, END)` (otherwise CBC/GCM return `WC_HW_E` under
  `WC_HSE_NO_ALLOC`, or fall back to bounce buffers under plain zero-copy).
- **Provisioning (`hse_provision.h`):** `wc_HSE_FormatKeyCatalogs*()` formats
  persistent NVM and RAM key catalogs (reformatting existing keys; tables must
  be zero-terminated, HSE-reachable, and valid until completion/reclaim;
  D-cache is cleaned automatically). Define `WC_TEST_FORMAT_KEY_CATALOGS` only
  for test/demo builds to enable `NVM_Catalog` / `RAM_Catalog` (also aliased as
  `wc_HSE_TestNvmCatalog` / `wc_HSE_TestRamCatalog`; compact layout selectable
  via `WC_HSE_TEST_CATALOG_COMPACT`, defaulted under `FREERTOS`),
  `wc_HSE_FormatNvmKeyCatalog()` (aliased as `wc_HSE_FormatTestKeyCatalogs()`),
  and distinct `WC_TEST_AES_CBC_ID` (slot 0), `WC_TEST_AES_GCM_ID` (slot 1),
  `WC_TEST_AES_ECB_ID` (slot 2), and `WC_TEST_CMAC_ID` (slot 3) presets. Call
  `wc_HSE_MuInit(1)` (or `wc_HSE_MuInit_heap(1, heap)`) once on MU0 to
  persistently activate MU1 in NVM.

#### CMAC offload usage and lifecycle

CMAC offload (`WOLFSSL_S32K3_CMAC`, requiring `WOLFSSL_CMAC` or `HAVE_CMAC_KDF`
in `user_settings.h`, `!NO_AES`, `!WC_HSE_NO_ALLOC`,
`!WOLFSSL_NO_AES_KEY_SET_CHECK`, and `HSE_SPT_STREAM_CTX_IMPORT_EXPORT`; also
define `WOLFSSL_AES_DIRECT` for software fallback and
`wc_AesCmacGenerate_ex()` / `wc_AesCmacVerify_ex()`)
activates only on `Cmac` objects created
with `wc_InitCmac_Id()` and a 7-byte HSE key `id[]` (same `[0..6]` layout as
AES; plain `wc_InitCmac_ex()` with `idLen == 0` runs in software):

```c
#include <wolfssl/wolfcrypt/cmac.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_cryptocb.h>
/* Define WC_HSE_PUBLIC (or WOLFSSL_S32K3_HSE_PUBLIC) before settings.h to
 * expose wc_HSE_IdSetFlags() and direct wc_s32k3_cmac_* helpers: */
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>

Cmac   cmac;
byte   tag[WC_AES_BLOCK_SIZE];
word32 tagSz = sizeof(tag); /* or truncated [WC_CMAC_TAG_MIN_SZ, 16] */
int    ret;
byte   id[WC_HSE_ID_MIN_LEN] = {
    WC_HSE_KEY_CATALOG_ID_RAM, 0, 3, 0, 0, 0, WC_HSE_CTRL_IMPORT
};
wc_HSE_IdSetFlags(id, WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY);
ret = wc_InitCmac_Id(&cmac, key, 16, WC_CMAC_AES, NULL, id, sizeof(id),
                     NULL, WOLFSSL_S32_DEVID);
if (ret == 0) {
    ret = wc_CmacUpdate(&cmac, msg, msgSz);
}
if (ret == 0) {
    ret = wc_CmacFinal(&cmac, tag, &tagSz); /* frees devCtx, keeps RAM slot */
}
else {
    (void)wc_CmacFree(&cmac);
}

/* SKIP_IMPORT (pre-provisioned NVM/RAM slot; key pointer may be NULL): */
id[WC_HSE_ID_CATALOG] = WC_HSE_KEY_CATALOG_ID_NVM;
id[WC_HSE_ID_CTRL]    = WC_HSE_CTRL_SKIP_IMPORT;
ret = wc_InitCmac_Id(&cmac, NULL, 16, WC_CMAC_AES, NULL, id, sizeof(id),
                     NULL, WOLFSSL_S32_DEVID);
if (ret == 0) {
    ret = wc_CmacUpdate(&cmac, msg, msgSz);
}
if (ret == 0) {
    ret = wc_CmacFinal(&cmac, tag, &tagSz); /* leaves NVM slot intact */
}
else {
    (void)wc_CmacFree(&cmac);
}
```

- **Upgrade note (auto-enable when `WOLFSSL_CMAC` or `HAVE_CMAC_KDF` is set):**
  When `WOLFSSL_CMAC` or `HAVE_CMAC_KDF` is defined (and none of `NO_AES`,
  `WC_HSE_NO_ALLOC`, or `WOLFSSL_NO_AES_KEY_SET_CHECK` is set),
  `WOLFSSL_S32K3_CMAC` is auto-enabled alongside any other active algorithms.
  Existing projects upgrading from AES-ECB-backed CMAC must: (1) add
  `hse_cmac.c` (plus `hse_aes.c` and `hse_mu.c` for shared key helpers) to
  their build, (2) prefer `key == NULL` for `WC_HSE_CTRL_SKIP_IMPORT` (so
  unregistered-device calls fail closed instead of installing a placeholder key
  in software), and (3) include
  `WC_HSE_KF_USAGE_SIGN` on CMAC key slots (ENCRYPT/DECRYPT-only ECB slots fail
  closed with `WC_HW_E`). Alternatively, select an explicit `WOLFSSL_S32K3_*`
  gate list (for example `#define WOLFSSL_S32K3_TRNG` or `WOLFSSL_S32K3_AES`)
  to opt out of CMAC offload.
- **`IMPORT` vs `SKIP_IMPORT` and key persistence:** Supports AES-128, AES-192,
  and AES-256 keys (`BAD_FUNC_ARG` for other sizes); because HSE owns the key,
  all three sizes work even when software `NO_AES_128`/`NO_AES_192`/
  `NO_AES_256` disables a size. `WC_HSE_CTRL_IMPORT` requires
  `WC_HSE_KEY_CATALOG_ID_RAM` and a non-NULL `key` (`BAD_FUNC_ARG` on NVM/ROM
  to prevent overwriting provisioned slots); use distinct RAM slots for
  concurrently live `IMPORT` `Cmac` objects so one context never overwrites
  another's key. `WC_HSE_CTRL_SKIP_IMPORT` binds a pre-provisioned HSE slot
  (RAM, NVM, or SHE) in zero HSE calls without importing or calling
  `wc_HSE_GetKeyBitLen_ex()` (caller `key` bytes are ignored; prefer
  `key == NULL` so unregistered-device calls fail closed in `_InitCmac_common()`
  rather than falling back to software with placeholder bytes) and requires an
  explicit `keySz` (`16`, `24`, or `32`; the `(NULL, 0)` device-key init
  convention is not supported). HSE enforces slot presence, key type, and
  `WC_HSE_KF_USAGE_SIGN` when CMAC runs; call `wc_HSE_GetKeyBitLen[_ex]()`
  explicitly if upfront slot inspection is needed. Do not call `wc_CMAC_Grow()`
  on an HSE-bound
  `Cmac` when `WOLFSSL_HASH_KEEP` is enabled (the port uses `cmac->msg` as a
  fixed `WC_HSE_FAST_CMAC_MAX_SIZE` buffer; mixing `wc_CMAC_Grow()` causes
  subsequent updates to return `BAD_STATE_E` and poison the context until
  `wc_CmacFree()`). Note that HSE CMAC
  uses `WC_HSE_AUTH_DIR_GENERATE` for both tag generation and
  `wc_AesCmacVerify_ex()` (constant-time tag comparison in wolfCrypt), so keys
  used for CMAC verification must include `WC_HSE_KF_USAGE_SIGN`.
  `cmac->aes.devCtx` stays bound
  from init until `wc_CmacFree()` / `wc_s32k3_cmac_free()`, which zeroizes and
  frees any `WOLFSSL_HASH_KEEP` buffer, inline `cmac->buffer`, and `devCtx`
  while preserving the HSE key slot (so keys persist across object lifetimes
  and for `SKIP_IMPORT` reuse; call `wc_HSE_EraseKey[_ex]()` explicitly when
  scrubbing an HSE RAM slot is required). Always
  pass an HSE-bound `Cmac` to `wc_CmacFree()` (or finalize via
  `wc_CmacFinal()`) before re-initializing it with `wc_InitCmac_Id()` or
  reusing it for keyed `wc_AesCmacGenerate_ex()` (since `_InitCmac_common()`
  zeroes the `Cmac` struct before invoking the callback), and after a
  `WC_TIMEOUT_E` from `wc_InitCmac_Id()` (the failed context stays bound and
  poisoned so `wc_CmacFree()` releases `devCtx` cleanly).
  Finalize or free every HSE-backed `Cmac` before calling
  `wc_S32K3_CryptoCb_UnRegisterDevice()` or `wolfCrypt_Cleanup()`, because
  `devCtx` is released through the CryptoCB free
  callback. If a non-NULL `heap` hint is passed to `wc_InitCmac_Id()`, keep
  that heap valid after any `WC_TIMEOUT_E` until the quarantined channel is
  reclaimed by `wc_HSE_ReclaimAllAbandoned()` (or `UnRegisterDevice()`).
- **One-shot, streaming, Fast CMAC, and heap usage:** Keyed one-shot
  `wc_AesCmacGenerate_ex()` / `wc_AesCmacVerify_ex()` calls (`key != NULL` and
  `in != NULL && out != NULL`) run on HSE if the `Cmac` object was already
  initialized via `wc_InitCmac_Id()`, and otherwise decline with
  `CRYPTOCB_UNAVAILABLE` (running in software without inspecting unbound
  context pointers); keyless `wc_AesCmacGenerate_ex(..., key=NULL, keySz=0,`
  `...)` also runs on an `wc_InitCmac_Id()`-bound context (note that when
  `in == NULL && inSz == 0`, upstream `cmac.c` returns from the CryptoCB Final
  branch directly without calling `wc_CmacFree()`, so call `wc_CmacFree()`
  afterwards or pass a non-NULL `in` pointer). Streaming acquires a
  pooled HSE stream slot and MU channel only when HSE work is required
  (buffer-only updates `<= 16` bytes avoid stream/channel acquisition and HSE
  round-trips), chunks updates at `WC_HSE_CMAC_INPUT_MAX_SIZE` (default
  `1792U`), dispatches via zero-copy `_ex` helpers when
  `WC_HSE_ZERO_COPY_ENABLED` is active and buffers are DMA-reachable (otherwise
  bouncing through quarantined port-owned DMA buffers), and persists the
  exported HSE stream context across calls. When both `WOLFSSL_HASH_KEEP` and
  `HSE_SPT_FAST_CMAC` are enabled, messages whose cumulative length stays
  `<= WC_HSE_FAST_CMAC_MAX_SIZE` (default `255U`) are buffered in a single
  fixed-size `WC_HSE_FAST_CMAC_MAX_SIZE`-byte heap allocation (no `XREALLOC`)
  without acquiring an HSE stream or channel, and dispatched via
  `wc_HSE_FastCmac_ex()` at Final; crossing the limit drains `cmac->msg`
  and the new input into streaming CMAC under a single Start/Export and
  zeroizes/frees `cmac->msg`. Without `HSE_SPT_FAST_CMAC`, `WOLFSSL_HASH_KEEP`
  buffering is bypassed and updates stream directly.
- **Differences from software CMAC and fail-closed rule:** Truncated tags in
  `[WC_CMAC_TAG_MIN_SZ, 16]` (such as 4- or 8-byte SecOC MACs) are supported by
  generating a full 16-byte tag in HSE, copying `*outSz` bytes, and wiping the
  temporary buffer. Empty (`0`-byte) and short (`<= 16`-byte) messages are
  handled via HSE One-Pass (`wc_HSE_Cmac_OnePass_alloc_ex()`) or Fast CMAC
  without starting a stream, matching software CMAC. Successful
  `wc_CmacFinalNoFree()` clears `cmac->buffer`, `bufferSz`, and `totalSz` so
  subsequent updates start a clean message under the same key. Any HSE,
  stream/channel acquisition, or allocation failure during Update or Final
  poisons the context so all subsequent `wc_CmacUpdate()` / `wc_CmacFinal()`
  calls fail closed with `WC_HW_E` until freed and re-initialized. Calling
  `wc_s32k3_cmac_fast_final()` on a context that has already transitioned to
  streaming returns `BAD_STATE_E`. `WOLFSSL_S32K3_CMAC` is incompatible with
  `WC_HSE_NO_ALLOC` and `WOLFSSL_NO_AES_KEY_SET_CHECK` (auto-disabled under
  either, and `#error` if forced).

#### ECC / ECDH offload usage and lifecycle

When `HAVE_ECC` is enabled (and `WC_HSE_NO_ALLOC` is not set),
`WOLFSSL_S32K3_ECC` offloads NIST P-256 and P-521 ECDSA sign/verify, keypair
generation, public-key export, and optional HSE key-handle ECDH through
`WOLFSSL_S32_DEVID`:

- **7-byte `id[]` layout and required `WC_HSE_KF_*` flags:** Initialize keys
  with `wc_ecc_init_id(&key, id, sizeof(id), heap, WOLFSSL_S32_DEVID)` using the
  same 7-byte layout as AES/CMAC (`[catalog, group, slot, mu, flags_lo,
  flags_hi, ctrl]`). Set `WC_HSE_KF_USAGE_SIGN` / `WC_HSE_KF_USAGE_VERIFY` for
  ECDSA, `WC_HSE_KF_USAGE_EXCHANGE` for ECDH, and `WC_HSE_KF_ACCESS_EXPORTABLE`
  when public-key export is required (`wc_ecc_export_x963()`, `SKIP_IMPORT`
  `SetKey`, and `SKIP_IMPORT` keygen; `IMPORT` keygen does not require
  `EXPORTABLE`). Direct HAL helpers such as `wc_HSE_IdSetFlags()` and
  `wc_HSE_EraseKey()` require `WC_HSE_PUBLIC` (or `WOLFSSL_S32K3_HSE_PUBLIC`).

```c
/* IMPORT example: import a P-256 keypair into RAM group 1, slot 0, MU0.
 * Requires WC_HSE_PUBLIC or WOLFSSL_S32K3_HSE_PUBLIC for wc_HSE_IdSetFlags. */
byte id[WC_HSE_ID_MIN_LEN] = {
    WC_HSE_KEY_CATALOG_ID_RAM, WC_HSE_RAM_ECC_PAIR_P256_GROUP, 0, 0,
    0, 0, WC_HSE_CTRL_IMPORT
};
wc_HSE_IdSetFlags(id, WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY |
                      WC_HSE_KF_ACCESS_EXPORTABLE);
wc_ecc_init_id(&key, id, sizeof(id), NULL, WOLFSSL_S32_DEVID);
wc_ecc_import_private_key_ex(priv, privSz, pub, pubSz, &key, ECC_SECP256R1);

/* SKIP_IMPORT example: bind to a pre-provisioned NVM/RAM slot without writing
 * key material. Both SetKey and keygen validate slot bit length, HSE curve ID,
 * and key type (ECC_PAIR for private, ECC_PAIR or ECC_PUB for public) and
 * export the slot's public point into key->pubkey (requiring EXPORTABLE);
 * keygen with SKIP_IMPORT does not generate a new key. */
id[WC_HSE_ID_CTRL] = WC_HSE_CTRL_SKIP_IMPORT;
wc_ecc_init_id(&nvmKey, id, sizeof(id), NULL, WOLFSSL_S32_DEVID);
wc_ecc_make_key_ex(&rng, 32, &nvmKey, ECC_SECP256R1); /* exports pubkey only */
```

- **Keypair generation (`WC_PK_TYPE_EC_KEYGEN`):** By default, `IMPORT` keygen
  generates a P-256 or P-521 key in software using the caller's `WC_RNG` (or a
  temporary DRBG on `WOLFSSL_S32_DEVID` if `rng == NULL`) and imports it into
  the RAM HSE slot (reusing the generated public point without an extra
  `EXPORT_KEY`). Define `WOLFSSL_S32K3_ECC_NATIVE_KEYGEN` to generate the
  keypair directly inside HSE (receiving the raw public point in the
  `KEY_GENERATE` response, ignoring `rng` and `size`). Neither `IMPORT` path
  requires `WC_HSE_KF_ACCESS_EXPORTABLE`. Unsupported curves on HSE id-bound
  keys fail closed with `ECC_CURVE_OID_E` without modifying any existing RAM
  slot or setting `WC_HSE_CTRL_SW_KEY`, and error paths wipe `key->k`.
- **ECDSA sign/verify, peer validation, and fail-closed rule:** Sign and verify
  validate both the slot's bit length and `specific.eccCurveId` (NIST P-256 or
  P-521, matching `key->dp->size` when set) via a single `GET_KEY_INFO` call,
  and accept SHA-1/224/256/384/512 pre-hashed digests (`20/28/32/48/64` bytes,
  independent of wolfSSL software SHA build options; note wolfCrypt's
  `wc_ecc_sign_hash()` still enforces `WC_MIN_DIGEST_SIZE_FOR_SIGN`..
  `WC_MAX_DIGEST_SIZE` before invoking CryptoCB). Short signature buffers return
  `BUFFER_E` (checked before HSE sign in `NO_ASN` builds). DER verification
  enforces canonical DER encoding matching wolfCrypt software decoding and
  honors `WOLFSSL_SMALL_STACK`. Non-`SKIP_IMPORT` public-key `SetKey` runs
  `wc_ecc_check_key()` before sending `IMPORT_KEY` to reject off-curve and
  infinity points. Note that HSE firmware rejects all-zero ECDSA digests
  (returning `WC_HW_E` even when `WC_HSE_CTRL_SW_KEY` is set; this is why
  `WC_TEST_FORMAT_KEY_CATALOGS` enables
  `WC_TEST_NO_ECC_SIGN_VERIFY_ZERO_DIGEST`), and plain unauthenticated ECC
  `IMPORT_KEY` operations (`IMPORT` SetKey, software keygen + import, and
  importing a peer public key for ECDH) require HSE SuperUser rights (under
  User rights, use `WOLFSSL_S32K3_ECC_NATIVE_KEYGEN` and/or `SKIP_IMPORT` on
  pre-provisioned slots). Unless `WC_HSE_ECC_KEEP_SW_PRIV` is defined (which
  retains the software private scalar and sets `WC_HSE_CTRL_SW_KEY`),
  HSE-imported private keys contain no software scalar and fail closed
  (`WC_HW_E` / `MISSING_KEY` / `BAD_FUNC_ARG`) on HSE errors, unmapped hash
  lengths, or when ECDSA offload is opted out via
  `WOLFSSL_S32K3_DO_NOT_USE_ECDSA_SIGN` /
  `WOLFSSL_S32K3_DO_NOT_USE_ECDSA_VERIFY`. Because HSE-only keys have `d == 0`
  in host memory, always sign via `wc_ecc_sign_hash()` (not software-only
  `wc_ecc_sign_hash_ex()`) and keep `WOLFSSL_S32_DEVID` registered while HSE
  keys are in use. Host-side validation failures (`BAD_FUNC_ARG` or off-curve
  `wc_ecc_check_key()` failure) return before modifying `obj` or erasing any
  existing RAM slot; on a failed HSE `IMPORT_KEY` or post-import metadata
  error, stale software metadata is cleared and any previously populated RAM
  slot is erased (unless timed out).
- **Key-handle ECDH (`WOLFSSL_S32K3_ECDH` + `WC_RETURN_ECDH_HSE_KEY_HANDLE`):**
  Pass `*outlen == sizeof(wc_hseKeyHandle_t)` (4) with the target RAM
  `wc_hseKeyHandle_t` packed into `out[0..3]`; the peer public key must share
  `private_key->devId` and a 7-byte HSE `id[]`. The derived shared secret stays
  inside HSE (never returned in `out`). Curve mismatch between two keys with
  non-NULL `dp` fails locally with `ECC_BAD_ARG_E` (0 HSE sends; if either
  `dp` is NULL, HSE reports `WC_HW_E`). Any other `*outlen` or non-HSE peer
  returns `CRYPTOCB_UNAVAILABLE` only when `WC_HSE_CTRL_SW_KEY` is set
  (`WC_HSE_ECC_KEEP_SW_PRIV`), and fails closed with `MISSING_KEY` otherwise:

```c
wc_hseKeyHandle_t target =
    WC_HSE_KEY_HANDLE(WC_HSE_KEY_CATALOG_ID_RAM,
                      WC_HSE_RAM_SHARED_SECRET_P256_GROUP, 0);
byte out[sizeof(wc_hseKeyHandle_t)];
word32 outLen = (word32)sizeof(out);
XMEMCPY(out, &target, sizeof(target));
wc_ecc_shared_secret(&hwPriv, &hwPeerPub, out, &outLen);
```

- **ExportKey, size queries, and free lifecycle:**
  `wc_S32K3_CryptoCb_ExportKey()` exports only the public key from HSE (private
  scalar export is rejected with `BAD_FUNC_ARG` by wolfCrypt).
  `WC_PK_TYPE_EC_GET_SIZE` and
  `WC_PK_TYPE_EC_GET_SIG_SIZE` query the HSE slot when `key->dp == NULL`.
  `wc_ecc_free()` invokes `wc_s32k3_ecc_free_ctx()`, which frees only the host
  `devCtx` and leaves HSE key slots intact (matching `wc_s32k3_aes_free()` and
  `wc_s32k3_cmac_free()`); applications requiring RAM slot erasure should call
  `wc_HSE_EraseKey()` explicitly before `wc_ecc_free()` (requires
  `WC_HSE_PUBLIC` / `WOLFSSL_S32K3_HSE_PUBLIC`). Every live `ecc_key` must use
  a unique HSE slot ID, and pre-provisioned keys referenced by ID (including
  `wolfSSL_CTX_use_PrivateKey_Id()`) must set `WC_HSE_CTRL_SKIP_IMPORT` in
  `id[6]` so SetKey/keygen never overwrites the slot.
- **Direct ECC/ECDH HAL and zero-copy `_native` APIs (`WC_HSE_PUBLIC`):**
  Defining `WC_HSE_PUBLIC` (or `WOLFSSL_S32K3_HSE_PUBLIC`) also exposes direct
  HAL entry points (`wc_HSE_LoadEccPublicKey*`, `wc_HSE_LoadEccKeyPair*`,
  `wc_HSE_GenerateEccKeyPair*`, `wc_HSE_ExportEccPublicKey*`, `wc_HSE_EccSign*`,
  `wc_HSE_EccVerify*`, `wc_HSE_EccSharedSecret*`, `wc_s32k3_ecc_shared_secret*`,
  `wc_s32k3_ecc_free_ctx`, and zero-copy `*_native*` variants when
  `WC_HSE_ZERO_COPY_ENABLED` is active). All ECC HAL entry points support NIST
  P-256 and P-521 only; `wc_HSE_EccVerify*` and `wc_HSE_EccVerify_native*`
  always clear `*result = 0` on entry (when `result != NULL`), return
  `WC_HSE_SRV_RSP_OK` (`*result == 1`) on match, and return
  `WC_HSE_SRV_RSP_OK` (`*result == 0`) on invalid signature (callers must check
  both `rsp == WC_HSE_SRV_RSP_OK` and `*result == 1`). Direct `wc_HSE_LoadEcc*`
  / `*_native*` HAL
  functions do not perform host-side on-curve checks, and
  `wc_HSE_LoadEccKeyPair*` derives `key->pubkey` in SW when zero and clears
  `key->ku` under `WOLFSSL_ECC_BLIND_K`. Zero-copy `*_native*` functions require
  DMA-reachable caller buffers that remain owned by HSE after a timeout until
  reclaimed, and under `WC_HSE_STRICT_CACHE_ALIGN` (MT with D-cache active)
  reject non-32-byte-aligned lengths (including P-521 66/132-byte points and
  20/28/48-byte digests) with `WC_HSE_SRV_RSP_INVALID_PARAM`.
- **Forced/test macros and compile-time guards:** Enabling `WOLFSSL_S32K3_ECC`
  auto-enables `WOLF_CRYPTO_CB_SETKEY`, `WOLF_CRYPTO_CB_EXPORT_KEY`, and
  `WOLF_PRIVATE_KEY_ID`, and derives `WC_S32_CRYPTOCB_ECDSA_SIGN`/`_VERIFY`
  unless `NO_ECC_SIGN` / `(ECC_TIMING_RESISTANT && WC_NO_RNG)` /
  `NO_ECC_VERIFY` or `WOLFSSL_S32K3_DO_NOT_USE_ECDSA_SIGN`/`_VERIFY` is set.
  When `WC_TEST_FORMAT_KEY_CATALOGS` is also set, `hse_settings.h` defines
  `WC_TEST_NO_ECC_SIGN_VERIFY_ZERO_DIGEST` and (when `WC_HSE_ECC_KEEP_SW_PRIV`
  is off, for custom/unit HSE-only ECC harnesses)
  `WC_TEST_SKIP_ECC_PRIVATE_EXPORT` and `WC_TEST_SKIP_ECC_CHECK_KEY`.
  Running full stock `wolfcrypt_test()` with `WC_TEST_FORMAT_KEY_CATALOGS` +
  `WOLFSSL_S32K3_ECC` requires explicit `WC_HSE_ECC_KEEP_SW_PRIV` because stock
  `ecc_test_curve_size()` initializes both `userA` and `userB` onto the single
  `WC_TEST_ECC_PAIR_P256_ID` slot and calls raw-bytes `wc_ecc_shared_secret()`.
  Compile-time `#error` guards reject explicit `WOLFSSL_S32K3_ECC` with
  `WC_HSE_NO_ALLOC`, `NO_ECC_DHE`, or `WOLF_CRYPTO_CB_ONLY_ECC` (auto-enable
  skips `WOLFSSL_S32K3_ECC` when any of those are set),
  `WOLFSSL_S32K3_ECDH` without `WOLFSSL_S32K3_ECC` or
  `WC_RETURN_ECDH_HSE_KEY_HANDLE`, and `WC_HSE_ECC_KEEP_SW_PRIV` with
  `WOLFSSL_ECC_BLIND_K` or `WOLFSSL_S32K3_ECC_NATIVE_KEYGEN`. Note that
  enabling `WOLFSSL_ECC_BLIND_K` with `NO_DEV_RANDOM` requires a
  `CUSTOM_RAND_GENERATE_SEED` hook because wolfCrypt's `ecc_blind_k_rng()`
  initializes a temporary `INVALID_DEVID` RNG during private-key import.

### RSA (raw modexp, PKCS#1 v1.5 HAL, keygen, SetKey / ExportKey)

- **Key ID binding and HSE catalog placement:** Only `RsaKey` objects
  initialized with `wc_InitRsaKey_Id()` and a 7-byte HSE `id[]` are offloaded;
  plain `wc_InitRsaKey_ex()` objects run in software. On S32K3 HSE-B, RSA key
  pairs (`WC_HSE_KEY_TYPE_RSA_PAIR`) reside in the **NVM** catalog, while
  RSA public keys (`WC_HSE_KEY_TYPE_RSA_PUB`) may reside in RAM or NVM. Every
  live `RsaKey` must use a unique HSE slot ID; keys referencing a
  pre-provisioned slot (including per-handshake keys) must set
  `WC_HSE_CTRL_SKIP_IMPORT` so decoding does not overwrite an existing slot.
  On `wc_FreeRsaKey()` (`wc_s32k3_rsa_free_ctx()`), host-side `devCtx` is
  freed while HSE RAM/NVM slots are left persistent (call `wc_HSE_EraseKey()`
  explicitly when erasing a slot):

```c
byte id[WC_HSE_ID_MIN_LEN] = {
    WC_HSE_KEY_CATALOG_ID_NVM, WC_HSE_NVM_RSA_PAIR_2048_GROUP, 0,
    0, /* MU0 */ 0, 0, 0 /* IMPORT; use WC_HSE_CTRL_SKIP_IMPORT if preloaded */
};
wc_HSE_IdSetFlags(id, WC_HSE_KF_USAGE_DECRYPT | WC_HSE_KF_USAGE_ENCRYPT |
                      WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY |
                      WC_HSE_KF_ACCESS_EXPORTABLE);
wc_InitRsaKey_Id(&key, id, sizeof(id), NULL, WOLFSSL_S32_DEVID);
wc_RsaPrivateKeyDecode(der, &idx, &key, derSz); /* imports into NVM slot 0 */
```
- **CryptoCB raw modexp vs direct PKCS#1 v1.5 HAL:** WolfCrypt's PK callback
  handles `WC_PK_TYPE_RSA` (`wc_RsaFunction`) via HSE `RSA_CIPHER` with
  `WC_HSE_RSA_ALGO_NO_PADDING`, requiring `inLen == modulusByteLen` on private
  operations. `WC_PK_TYPE_RSA_PKCS` is intentionally declined
  (`CRYPTOCB_UNAVAILABLE`) so `WOLF_CRYPTO_CB_RSA_PAD` builds still perform
  wolfCrypt's PKCS#1 v1.5 / OAEP / PSS padding and unpadding before invoking
  `WC_PK_TYPE_RSA`. Because HSE `RSA_CIPHER` uses `DECRYPT` (`c^d mod n`) for
  private exponentiation and `ENCRYPT` (`m^e mod n`) for public exponentiation,
  HSE RSA slots used through CryptoCB (`wc_RsaSSL_Sign`/`Verify`,
  `wc_RsaPSS_Sign`/`Verify`, `wc_RsaPublicEncrypt`/`PrivateDecrypt`) require
  `WC_HSE_KF_USAGE_DECRYPT` (private) and `WC_HSE_KF_USAGE_ENCRYPT` (public)
  flags. Pre-hashed RSASSA-PKCS1-v1.5 sign/verify using HSE's `SIGN` service
  (`bInputIsHashed = 1`, requiring `SIGN`/`VERIFY` flags) is exposed directly
  via `wc_HSE_RsaSign*`, `wc_HSE_RsaVerify*`, and
  `wc_s32k3_rsa_verify_wrapper*`.
- **Verify return contract and raw cipher API:** `wc_HSE_RsaVerify*` aligns
  with `wc_HSE_EccVerify*`: `*pResult` is cleared to `0` on entry (when
  non-NULL), valid signatures return `WC_HSE_SRV_RSP_OK` with `*pResult = 1`,
  and invalid signatures return `WC_HSE_SRV_RSP_OK` with `*pResult = 0`
  (callers must check both). `wc_s32k3_rsa_verify_wrapper*` clears
  `*result = 0` on entry,
  declines `INVALID_DEVID` keys (so `wc_FreeRsaKey()` always releases `devCtx`
  via the CryptoCB FREE hook), validates NULL/zero inputs and digest lengths
  (20/28/32/48/64 bytes, verifying standard non-truncated SHA-1/SHA-2
  DigestInfo encodings only, else `BAD_FUNC_ARG`), returns `0` with
  `*result = 1` on match, and returns `SIG_VERIFY_E` with `*result = 0` on
  `WC_HSE_SRV_RSP_VERIFY_FAILED`.
  `wc_HSE_RsaPublicDecrypt*` and `wc_HSE_RsaPrivateEncrypt*` perform raw
  `NO_PADDING` exponentiation only (`wc_HSE_RsaPublicDecrypt*` takes an
  `int* pResult` status output cleared to `0` on entry and set to `1` on
  `WC_HSE_SRV_RSP_OK`, returning `WC_HSE_SRV_RSP_INVALID_PARAM` if `NULL`).
  `wc_HSE_RsaPrivateEncrypt_ex()` and CryptoCB `RSA_PUBLIC_DECRYPT` always
  bounce output through the quarantined `_alloc` DMA buffer so a late HSE
  completion after a timeout cannot write into freed caller memory or
  wolfCrypt's `key->data`. In CryptoCB raw RSA (`WC_PK_TYPE_RSA`), the port
  always enforces `in > 1` on decrypt types (including OAEP, since CryptoCB does
  not pass `checkSmallCt`, returning `RSA_OUT_OF_RANGE_E` on `0`/`1` even for
  ID-only keys with empty `key->n`); whenever `key->n` is populated, it also
  enforces `inLen == nLen` on `RSA_PUBLIC_DECRYPT`, `in < n - 1` on decrypt
  types, and `in < n` on encrypt types.
- **SetKey, Keygen, and ExportKey:** `SetKey` clears any stale SW private
  components on `obj`. Under `IMPORT`, it stages DMA buffers (and, in heap
  descriptor mode, the service descriptor) before pre-erasing
  the HSE slot and copies `n`/`e` into `obj` (erasing orphaned RAM slots on
  copy failure).
  Under `SKIP_IMPORT`, it queries `GET_KEY_INFO`, validates `keyType`
  (`RSA_PAIR` for private, `RSA_PAIR`/`RSA_PUB` for public) and `keyBitLen`,
  exports `n`/`e` from HSE into `obj` (requiring `WC_HSE_KF_ACCESS_EXPORTABLE`
  on the pre-provisioned slot), and rejects any non-zero caller `tmpKey`
  modulus or exponent that does not match the HSE slot (any `SKIP_IMPORT` error
  clears `obj->n`/`obj->e` and sets `obj->type = -1`; empty `tmpKey` binds
  whatever is provisioned). `WC_PK_TYPE_RSA_GET_SIZE` also fails closed
  (`WC_HW_E`/`WC_TIMEOUT_E`/`BAD_FUNC_ARG`) on HSE or slot metadata errors
  when `key->n` is not populated in RAM. `wc_MakeRsaKey()` generates in
  software and imports by default (retaining `n`/`e` directly without calling
  `EXPORT_KEY`), or calls HSE `KEY_GENERATE` under
  `WOLFSSL_S32K3_RSA_NATIVE_KEYGEN` (returning the modulus directly via
  `pModulus` so neither keygen path requires `WC_HSE_KF_ACCESS_EXPORTABLE`,
  retrying transient `WC_HSE_SRV_RSP_GENERAL_ERROR` up to
  `WC_HSE_RSA_KEYGEN_RETRIES` outer attempts (which compound with
  `WC_HSE_RNG_RETRY_MAX` at the MU layer for
  `WC_HSE_RSA_KEYGEN_RETRIES * WC_HSE_RNG_RETRY_MAX` worst-case HSE attempts),
  calling `XYIELD()` once per retry when defined or spinning
  `WC_HSE_RSA_KEYGEN_RETRY_DELAY` iterations otherwise); under `SKIP_IMPORT`,
  it validates `RSA_PAIR`, `keyBitLen == size`, and exported exponent `== e`.
  `ExportKey` (`WC_PK_TYPE_RSA`) returns `CRYPTOCB_UNAVAILABLE` when `n`/`e`
  are already populated in RAM (allowing `wc_RsaFlattenPublicKey()` to succeed
  in software even without `WC_HSE_KF_ACCESS_EXPORTABLE`); otherwise it
  auto-binds `devCtx` if unset and exports public `n`/`e` from HSE (requiring
  `WC_HSE_KF_ACCESS_EXPORTABLE`; `wc_HSE_ExportRsaPublicKey*` rejects non-RSA
  `keyType` with `WC_HSE_SRV_RSP_INVALID_PARAM` and always sets
  `key->type = RSA_PUBLIC`; private components never leave HSE, so
  `wc_RsaExportKey()` observes 0-byte `d`/`p`/`q` because wolfCrypt shares
  `WC_PK_TYPE_RSA` between `wc_RsaFlattenPublicKey()` and `wc_RsaExportKey()`).
  `wc_FreeRsaKey()` invokes `wc_s32k3_rsa_free_ctx()`, which frees only host
  `devCtx` and preserves HSE key slots (matching AES, CMAC, and ECC); callers
  requiring RAM or NVM slot erasure must call `wc_HSE_EraseKey()` explicitly.
- **Direct RSA HAL and zero-copy `_native` APIs (`WC_HSE_PUBLIC`):**
  Low-level `wc_HSE_ImportRsaPrivateKey*`, `wc_HSE_ImportRsaPublicKey*`,
  `wc_HSE_GenerateRsaKeyPair*`, `wc_HSE_ExportRsaPublicKey*`,
  `wc_HSE_RsaSign*` (`_alloc*` / `_native*`), `wc_HSE_RsaVerify*`
  (`_alloc*` / `_native*`), `wc_HSE_RsaPublicDecrypt*` (`_alloc*` / `_native*`),
  `wc_HSE_RsaPrivateEncrypt*` (`_alloc*` / `_native*`), `wc_HSE_EraseKey*`,
  `wc_s32k3_rsa_verify_wrapper*`, and `wc_s32k3_rsa_free_ctx` are compiled
  with hidden visibility by default and exported only when `WC_HSE_PUBLIC`
  (or `WOLFSSL_S32K3_HSE_PUBLIC`) is defined. Import limits are
  `n <= RSA_MAX_SIZE / 8`, `e <= 16` bytes, and `d <= n`; keygen requires
  `RSA_MIN_SIZE <= keyBitLen <= RSA_MAX_SIZE` and odd `e >= 3` (note that
  direct `wc_HSE_GenerateRsaKeyPair*` does not return `n`, so HAL callers
  needing `n` must pass `WC_HSE_KF_ACCESS_EXPORTABLE` and call
  `wc_HSE_ExportRsaPublicKey*`); `wc_HSE_RsaSign*` / `wc_HSE_RsaVerify*`
  validate locally before sending to HSE that `hashAlgo` is a
  `WC_HSE_HASH_ALGO_SHA_1` / `SHA2_224` / `SHA2_256` / `SHA2_384` / `SHA2_512`
  ID matching `hashLen` (`WC_HSE_SRV_RSP_INVALID_PARAM` on mismatch).
  Direct `_native` raw-cipher calls invalidate, zero, and cache-clean full
  caller `pOut` capacity on any non-OK, non-TIMEOUT completion or out-of-range
  HSE output length; whenever `_native` executes (directly, or via
  `wc_HSE_RsaSign*`/`wc_HSE_RsaPublicDecrypt*` with DMA-reachable caller
  buffers under `WC_HSE_ZERO_COPY_ENABLED`), caller buffers remain HSE-owned
  after `WC_HSE_SRV_RSP_TIMEOUT` until `wc_HSE_ReclaimAllAbandoned()` / channel
  reclaim runs (never touch, free, or reuse them early).
  Under `WC_HSE_ZERO_COPY_ENABLED` + MT with D-cache active
  (`WC_HSE_STRICT_CACHE_ALIGN`), every `_native` caller buffer must have a
  32-byte-aligned address AND length (so 20/28/48-byte digests return
  `WC_HSE_SRV_RSP_INVALID_PARAM` on `_native`; dispatchers fall back to
  `_alloc`).
- **Forced/test macros and compile-time guards:** Enabling `WOLFSSL_S32K3_RSA`
  auto-enables `WOLF_CRYPTO_CB_SETKEY`, `WOLF_CRYPTO_CB_EXPORT_KEY`, and
  `WOLF_PRIVATE_KEY_ID`, and derives `WC_S32_CRYPTOCB_RSA_SIGN` /
  `WC_S32_CRYPTOCB_RSA_VERIFY` unless `WOLFSSL_S32K3_DO_NOT_USE_RSA_SIGN`
  (auto-set under `WOLFSSL_RSA_VERIFY_ONLY`, `WOLFSSL_RSA_PUBLIC_ONLY`, or
  `WOLFSSL_TINY_TLS13_CERT && WOLFSSL_TINY_TLS13_RSA_VERIFY`) or
  `WOLFSSL_S32K3_DO_NOT_USE_RSA_VERIFY` is defined. When
  `WOLFSSL_S32K3_DO_NOT_USE_RSA_SIGN` is set, private operations on HSE-bound
  keys whose software private exponent is empty fail closed with `MISSING_KEY`
  (never falling back to software with `d == 0`). When
  `WOLFSSL_S32K3_DO_NOT_USE_RSA_VERIFY` is set, public operations return
  `CRYPTOCB_UNAVAILABLE` and fall back to software using the RAM-resident
  `n`/`e` populated by SetKey/keygen. When `WC_TEST_FORMAT_KEY_CATALOGS` is
  also set, `hse_settings.h` defines `WC_TEST_SKIP_RSA_PRIVATE_EXPORT`.
  Compile-time `#error` guards reject `WC_HSE_RSA_KEYGEN_RETRIES <= 0` and
  `WOLFSSL_S32K3_RSA` with `WC_HSE_NO_ALLOC`, `WOLF_CRYPTO_CB_ONLY_RSA`, or
  `WOLFSSL_NO_RSA_SW` (same as ECC, since the port relies on software padding
  and optional SW keygen/fallback and bounces CryptoCB output through
  quarantined port-owned DMA buffers).

#### SHE offload usage and lifecycle (`WOLFSSL_S32K3_SHE`)

Defining `WOLFSSL_SHE` together with AES-CBC (`!NO_AES`, `!NO_AES_CBC`),
CMAC (`WOLFSSL_CMAC` or `HAVE_CMAC_KDF`), AES direct (`WOLFSSL_AES_DIRECT` or
a mode that derives it in `settings.h` such as `WOLFSSL_AES_COUNTER`, `CFB`,
`OFB`, `XTS`, or `WOLFSSL_DTLS13`), and without `NO_WC_SHE_IMPORT_M123` or
`WC_HSE_NO_ALLOC` auto-enables `WOLFSSL_S32K3_SHE` (unless an explicit
non-SHE `WOLFSSL_S32K3_*` gate is set). Defining `WOLFSSL_S32K3_SHE` is
additive (it does not disable TRNG, SHA, AES, CMAC, ECC, or RSA auto-enable)
and forces `WOLFSSL_SHE_EXTENDED`, `WOLF_PRIVATE_KEY_ID`, and (when
`WC_USE_DEVID` is defined without `WC_TEST_SHE_LOADKEY_ID`)
`NO_WC_SHE_LOADKEY_TEST`. Enabling `WOLFSSL_S32K3_SHE` (explicit or auto) also
defines `WC_HSE_CATALOG_SHE` to select the SHE-first key-catalog layout (5 NVM
SHE groups, 1 RAM SHE group) across both `settings.h` and HAL translation units
unless `WC_HSE_NO_CATALOG_SHE` is defined to opt out of catalog group shifting.
`HSE_SPT_SHE` must be present in the HSE interface headers for `hse_she.c` and
`WC_S32_CRYPTOCB_SHE` to compile (explicit `WOLFSSL_S32K3_SHE` fails with
`#error` when `HSE_SPT_SHE` is absent, while auto-enabled SHE silently undefs
`WC_S32_CRYPTOCB_SHE`); `s32k3_she_source_cb.c` has no HSE header dependency.
To select the SHE-first key-catalog layout without enabling
`WOLFSSL_S32K3_SHE`, define `WC_HSE_CATALOG_SHE` directly.

```c
/* Target (S32K3): fetch UID and load NVM group 1, slot 0 (KEY_11) using
 * M1-M3 and expected M4/M5 produced off-device by s32k3_she_source_cryptocb. */
byte id[WC_HSE_ID_MIN_LEN] = {
    WC_HSE_KEY_CATALOG_ID_NVM, 1, 0, 0, 0, 0, 0
};
byte challenge[16] = { 0 }; /* fill with 16-byte random challenge */
byte uid[WC_SHE_UID_SZ];
byte m1[WC_SHE_M1_SZ], m2[WC_SHE_M2_SZ], m3[WC_SHE_M3_SZ];
byte m4[WC_SHE_M4_SZ], m5[WC_SHE_M5_SZ];
byte expM4[WC_SHE_M4_SZ], expM5[WC_SHE_M5_SZ];
wc_SHE she;
int ret;

ret = wc_SHE_Init_Id(&she, id, (int)sizeof(id), NULL, WOLFSSL_S32_DEVID);
if (ret == 0) {
    ret = wc_SHE_GetUID(&she, uid, sizeof(uid), challenge);
    wc_SHE_Free(&she);
}

/* Populate m1..m3 and expM4/expM5 from s32k3_she_source_cryptocb, then
 * load into HSE with separate output buffers (never alias m4/m5 to expM4/5): */
if (ret == 0) {
    ret = wc_SHE_LoadKey_Verify_Id(id, (int)sizeof(id), NULL, WOLFSSL_S32_DEVID,
                                   m1, sizeof(m1), m2, sizeof(m2),
                                   m3, sizeof(m3),
                                   m4, sizeof(m4), m5, sizeof(m5),
                                   expM4, sizeof(expM4), expM5, sizeof(expM5));
}
```

- **Key ID (`id[]`) layout and fallback:** `wc_S32K3_CryptoCb_SHE` requires
  `wc_SHE_Init_Id()` with `idLen == WC_HSE_ID_MIN_LEN` (7) bytes (matching
  AES/CMAC/ECC/RSA); contexts with any other `idLen` (including id-less
  contexts) return `CRYPTOCB_UNAVAILABLE` (falling back to wolfCrypt software
  SHE for M1-M5; `WC_SHE_GET_UID` has no software fallback unless
  `WC_SHE_SW_DEFAULT` is defined). The callback reads `id[WC_HSE_ID_CATALOG]`
  (`NVM` groups 0-4, using group 0 slot `WC_S32K3_SHE_BOOT_MAC_SLOT` (`0xFF`)
  for `BOOT_MAC` `0x03`, or `RAM` groups 0-4 slot 0 -> `RAM_KEY` `0x0E` where
  `id[WC_HSE_ID_GROUP]` carries the auth key's `sheGroupIndex` `0..4`),
  `id[WC_HSE_ID_GROUP]`, `id[WC_HSE_ID_SLOT]`, and `id[WC_HSE_ID_MU]`;
  key-flag and control bytes are ignored. (Subsequent AES/CMAC operations on
  `RAM_KEY` always use `id[] = {RAM, 0, 0}`.)
- **6-bit NXP FID flags, `targetKeyId`, and `authKeyId`:** On HSE-bound
  (`WOLFSSL_S32_DEVID` with 7-byte `id[]`) and source-callback
  (`WOLFSSL_S32K3_SW_GEN_DEVID`) contexts, the `flags` argument to
  `wc_SHE_GenerateM1M2M3()` is interpreted as NXP's 6-bit FID (`0..0x3F`, built
  with `WC_HSE_SHE_FLAG_*` from `s32k3_she_source_cb.h`, where `WRITE_PROTECT`
  is bit 5 and `VERIFY_ONLY` is bit 0). **Do not** pass core wolfCrypt 4-bit
  `WC_SHE_FLAG_*` constants (where `WRITE_PROTECT` is bit 0) to HSE-bound or
  source-callback contexts. Both `authKeyId` and non-zero `targetKeyId` are
  decoded from canonical `WC_S32K3_SHE_*_ID` (`MASTER_ECU_KEY`,
  `BOOT_MAC_KEY`, `BOOT_MAC`, `KEY_1..10`, `RAM_KEY`, `KEY_11..50`) and
  validated against NXP `hse_srv_she_cmds.h` / HIS SHE authorization rules:
  `MASTER_ECU_KEY` requires `MASTER_ECU_KEY`; `BOOT_MAC_KEY`/`BOOT_MAC`
  require `MASTER_ECU_KEY` or `BOOT_MAC_KEY`; `KEY_1..KEY_50` require
  `MASTER_ECU_KEY` or self-auth; `RAM_KEY` requires `SECRET_KEY` (group 0) or
  any user key `KEY_1..KEY_50` (using the auth key's group `0..4` for KDF
  constants and `sheGroupIndex`). On `WOLFSSL_S32_DEVID`, a non-zero
  `targetKeyId` must match `id[]`'s decoded slot and group (for `RAM_KEY`,
  `authKeyId`'s group must match `id[WC_HSE_ID_GROUP]`; `BAD_FUNC_ARG` on
  mismatch; pass `targetKeyId == 0` to derive from `id[]`). M2P header and
  group KDF overrides are scoped to each call and restored before returning.
- **M4/M5 loading, GetUID, and unsupported ops:** On HSE-bound contexts,
  `wc_SHE_GenerateM4M5()` ignores its `uid`, `authKeyId`, `newKey`, and
  `counter` arguments (any non-zero `targetKeyId` must match `id[]`, returning
  `BAD_FUNC_ARG` otherwise), commits the imported M1-M3 into HSE via
  quarantined `wc_HSE_SheLoadKey_alloc_ex()`, and returns HSE's M4/M5 proof
  (use `wc_SHE_LoadKey_Verify_Id()` as the normal entry point). It requires
  `wc_SHE_ImportM1M2M3()` first (`BAD_STATE_E` otherwise) and validates both
  `id[]`'s slot and that the imported M1 target key ID matches `id[]` (and
  that non-zero `RAM_KEY` `id[GROUP]` pairs with a `KEY_1..50` authID;
  `BAD_FUNC_ARG` on mismatch).
  `WC_SHE_GET_UID` requires an `id[]`-bound context and `ctx` pointing to **16
  readable bytes** (returns `BAD_FUNC_ARG` if `ctx == NULL`) and calls
  `wc_HSE_SheGetId_alloc_ex()`; the HSE `SREG` and `MAC` outputs are discarded,
  so the returned 15-byte UID is unauthenticated (use direct
  `wc_HSE_SheGetId*()` if you need to verify the CMAC over
  `challenge || uid || sreg`). HSE timeouts map to `WC_TIMEOUT_E` with channel
  quarantine. `WC_SHE_GET_COUNTER` and `WC_SHE_EXPORT_KEY` return
  `CRYPTOCB_UNAVAILABLE`.
- **Off-device source callback (`s32k3_she_source_cb.c` /
  `s32k3_she_source_cb.h`):** Register `s32k3_she_source_cryptocb` at
  `WOLFSSL_S32K3_SW_GEN_DEVID` (default `WOLFSSL_S32_DEVID + 1`, or `10` on
  non-S32K3 hosts; `#error` checked in `s32k3_she_source_cb.c` against HSE
  devIds; callers must check registration succeeds because an unregistered
  `devId` falls back to core 4-bit software SHE) to generate M1-M5 in pure
  software using explicit non-zero
  `WC_S32K3_SHE_*_ID` identifiers and `WC_HSE_SHE_FLAG_*` 6-bit FID helpers
  (both defined in `s32k3_she_source_cb.h` with zero HSE/BSP header
  dependencies). Helper `s32k3_she_source_slot_to_keyid(grp, slt)` maps NVM
  `(group, slot)` (including `(0, WC_S32K3_SHE_BOOT_MAC_SLOT)` -> `BOOT_MAC`)
  to the 4-bit SHE protocol key ID (`0x04..0x0D`, `0x03` for `BOOT_MAC`),
  which pairs with `s32k3_she_source_set_group_kdf(she, grp)` for groups 1..4
  (on `s32k3_she_source_cryptocb`, bare 4-bit IDs preserve the caller's
  `s32k3_she_source_set_group_kdf()` state, while extended `KEY_11..KEY_50`
  IDs or `RAM_KEY` with an extended `authKeyId` automatically scope and restore
  group KDF constants per call; M2P headers are always scoped and restored, and
  M4P headers are computed dynamically from each call's `counter`). On
  non-S32K3 hosts (where `hse_settings.h` is not included), define
  `WOLFSSL_SHE`, `WOLFSSL_S32K3_SHE`, `WOLFSSL_SHE_EXTENDED`, and
  `WOLF_CRYPTO_CB` manually.
- **Direct SHE HAL and zero-copy `_native` APIs (`WC_HSE_PUBLIC`):**
  `wc_HSE_SheGetId`, `wc_HSE_SheGetId_ex`, `wc_HSE_SheGetId_alloc`,
  `wc_HSE_SheGetId_alloc_ex`, `wc_HSE_SheGetId_native`,
  `wc_HSE_SheGetId_native_ex` (`challenge[16]`, `uid[15]`, `sreg[1]`,
  `mac[16]`), and `wc_HSE_SheLoadKey`, `wc_HSE_SheLoadKey_ex`,
  `wc_HSE_SheLoadKey_alloc`, `wc_HSE_SheLoadKey_alloc_ex`,
  `wc_HSE_SheLoadKey_native`, `wc_HSE_SheLoadKey_native_ex`
  (`sheGroupIndex` in `0..4`, `m1[16]`, `m2[32]`, `m3[16]`, `m4[32]`,
  `m5[16]`). The `*_ex` variants run on a caller-owned
  `(muInstance, requestedCh)` acquired via `wc_MU_AcquireChannel()` and take a
  `heap` hint (which must remain valid until the channel is reclaimed after a
  timeout); the non-`_ex` wrappers call `wc_HSE_Init()`, acquire and release a
  channel on `WC_HSE_MU_DEFAULT`, and return `WC_HSE_SRV_RSP_*` or
  `(uint32_t)wc_MU_AcquireChannel()` error (`WC_HW_E`/`BAD_MUTEX_E`). `_ex`
  dispatches to `_native_ex` when `WC_HSE_ZERO_COPY_ENABLED &&
  !WC_HSE_STRICT_CACHE_ALIGN` and every buffer passes `wc_HSE_CanDma()`,
  otherwise bounces through `_alloc_ex`. Under `WC_HSE_STRICT_CACHE_ALIGN`,
  `_native*` always returns `WC_HSE_SRV_RSP_INVALID_PARAM` (1-16 B SHE buffers
  are smaller than a 32 B cache line). On `WC_HSE_SRV_RSP_TIMEOUT`, zero-copy
  `_native*` caller buffers remain owned by HSE until channel reclaim.
  `WOLFSSL_S32K3_SHE` is rejected with `#error` under `WC_HSE_NO_ALLOC`.

#### CryptoCB devId map

- `WOLFSSL_S32_DEVID` (default: `9`): Umbrella HSE callback (dispatches RNG/SEED
  to `WC_DEFAULT_RNG_DEVID`, SHA-256 to `WC_DEFAULT_SHA_DEVID`, AES
  CBC/ECB/GCM/SetKey, AES-CMAC, PK ECC/ECDSA/ECDH/RSA + ExportKey, and SHE using
  per-object `id[3]` MU)
- `WOLFSSL_S32K3_SW_GEN_DEVID` (default: `10`): Optional pure-SW
  `s32k3_she_source_cryptocb` (default `WOLFSSL_S32_DEVID + 1`)
- `WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0` (default: `11`): HSE DRG.3 on MU0
- `WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1` (default: `12`): HSE DRG.3 on MU1
- `WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0` (default: `13`): HSE DRG.4 on MU0
- `WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1` (default: `14`): HSE DRG.4 on MU1
- `WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0` (default: `15`): HSE PTG.3 on MU0
- `WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1` (default: `16`): HSE PTG.3 on MU1
- `WOLFSSL_S32K3_DEVID_SHA_MU0` (default: `17`): HSE SHA-256 on MU0
- `WOLFSSL_S32K3_DEVID_SHA_MU1` (default: `18`): HSE SHA-256 on MU1

All devId macros are `#ifndef`-guarded in `hse_settings.h`. `WOLFSSL_S32_DEVID`
must not collide with any `WOLFSSL_S32K3_DEVID_RNG_*` or
`WOLFSSL_S32K3_DEVID_SHA_*` value. When compiling the optional
`s32k3_she_source_cb.c`, `WOLFSSL_S32K3_SW_GEN_DEVID` (default
`WOLFSSL_S32_DEVID + 1`) must also not collide with any HSE devId —
override `WOLFSSL_S32K3_SW_GEN_DEVID` if you set `WOLFSSL_S32_DEVID` adjacent
to a child devId (e.g. `10`).

### Configuration macros

- `WC_HSE_NUM_MU_INSTANCES` (default: `2`): Number of MU instances (`1` or `2`
  per `nxp-mcuxpresso/ele_hseb` `hse_b_config.h`; set `1` if MU1 is unused)
- `WC_HSE_MU_NUM_CHANNELS` (default: `4`): Channels per MU instance (`4` per
  `hal_nxp` `S32K344_MU.h` / `ele_hseb` `hse_b_config.h`; channel 0 is admin per
  `ele_hseb` `hse_host.c` / `nxp-auto-linux` `hse-core.h`)
- `WC_HSE_STREAMS_PER_MU` (default: `HSE_STREAM_COUNT`): Simultaneous HSE
  streaming context slots per MU (`2` on HSE-B per `nxp-mcuxpresso/ele_hseb`
  `hse_b_config.h`)
- `WC_HSE_CACHE_LINE_BYTES` (default: `32U`): Cortex-M7 D-cache line size used
  for DMA alignment and padding
- `WC_DEFAULT_RNG_CLASS` (default: `WC_HSE_RNG_CLASS_PTG3_NUM`): Default RNG
  class (`WC_HSE_RNG_CLASS_DRG3_NUM`, `WC_HSE_RNG_CLASS_DRG4_NUM`, or
  `WC_HSE_RNG_CLASS_PTG3_NUM`)
- `WC_DEFAULT_RNG_MU` (default: `0`): Default MU instance for RNG (`<
  WC_HSE_NUM_MU_INSTANCES`)
- `WC_DEFAULT_SHA_MU` (default: `0`): Default MU instance for SHA-256 (`<
  WC_HSE_NUM_MU_INSTANCES`)
- `WC_HSE_SHA_CHUNK_SIZE` (default: `2048U`): Max bytes per HSE SHA-256 update
  chunk (`>= 64`; rounded down to a multiple of 64)
- `WOLFSSL_S32K3_TRNG` (default: auto): Enable HSE TRNG/SEED offload
  (auto-enabled unless `WC_NO_RNG` or another explicit `WOLFSSL_S32K3_*` gate is
  defined; defining alone disables SHA, AES, CMAC, ECC, RSA, and SHE offload)
- `WOLFSSL_S32K3_SHA` (default: auto): Enable HSE SHA-256 offload (auto-enabled
  unless `NO_SHA256`, `WC_HSE_NO_ALLOC`, or another explicit `WOLFSSL_S32K3_*`
  gate is defined; defining alone disables TRNG, AES, CMAC, ECC, RSA, and SHE
  offload)
- `WOLFSSL_S32K3_AES` (default: auto): Enable HSE AES-128/256 CBC/ECB/GCM
  offload (auto-enabled unless `NO_AES`, `WOLFSSL_NO_AES_KEY_SET_CHECK`,
  MT+cache `WC_HSE_NO_ALLOC`, or another explicit `WOLFSSL_S32K3_*` gate is
  defined; defining alone disables TRNG, SHA, CMAC, ECC, RSA, and SHE offload)
- `WOLFSSL_S32K3_CMAC` (default: auto): Enable HSE AES-CMAC offload
  (auto-enabled when `WOLFSSL_CMAC` or `HAVE_CMAC_KDF` is in `user_settings.h`
  and none of `NO_AES`, `WC_HSE_NO_ALLOC`, or `WOLFSSL_NO_AES_KEY_SET_CHECK` is
  set, unless another explicit `WOLFSSL_S32K3_*` gate is defined; also define
  `WOLFSSL_AES_DIRECT` for software fallback and `wc_AesCmacGenerate_ex()` /
  `wc_AesCmacVerify_ex()`; defining alone disables TRNG, SHA, AES, ECC, RSA, and
  SHE offload)
- `WOLFSSL_S32K3_ECC` (default: auto): Enable HSE P-256/P-521 ECC/ECDSA offload
  (auto-enabled when `HAVE_ECC` is set and none of `WC_HSE_NO_ALLOC`,
  `NO_ECC_DHE`, `WOLF_CRYPTO_CB_ONLY_ECC`, or another explicit `WOLFSSL_S32K3_*`
  gate is defined; defining alone disables TRNG, SHA, AES, CMAC, RSA, and SHE
  offload; ignored/undefined without `HAVE_ECC`; `#error` with
  `WC_HSE_NO_ALLOC`, `NO_ECC_DHE`, or `WOLF_CRYPTO_CB_ONLY_ECC`)
- `WOLFSSL_S32K3_DO_NOT_USE_ECDSA_SIGN` / `_VERIFY` (default: off): Opt out of
  HSE ECDSA sign or verify CryptoCB offload (auto-set under `NO_ECC_SIGN`,
  `ECC_TIMING_RESISTANT && WC_NO_RNG`, or `NO_ECC_VERIFY`; HSE-only keys still
  fail closed with `MISSING_KEY`)
- `WOLFSSL_S32K3_ECC_NATIVE_KEYGEN` (default: off): Generate ECC keypairs
  natively inside HSE instead of SW keygen + import
- `WC_HSE_ECC_KEEP_SW_PRIV` (default: off): Retain SW copy of ECC private key
  alongside HSE slot (`SW_KEY` fallback; required for stock `wolfcrypt_test()`
  with `WC_TEST_FORMAT_KEY_CATALOGS`; `#error` with native keygen or
  `WOLFSSL_ECC_BLIND_K`)
- `WOLFSSL_S32K3_ECDH` (default: off): Enable HSE ECDH key-handle offload
  (`#error` without both `WOLFSSL_S32K3_ECC` and
  `WC_RETURN_ECDH_HSE_KEY_HANDLE`)
- `WC_RETURN_ECDH_HSE_KEY_HANDLE` (default: off): Compute ECDH shared secret
  directly into caller-supplied RAM HSE target key handle (`*outlen == 4`)
- `WOLFSSL_S32K3_RSA` (default: auto): Explicit algorithm gate enabling HSE RSA
  offload (auto-enabled unless `NO_RSA`, `WC_HSE_NO_ALLOC`,
  `WOLF_CRYPTO_CB_ONLY_RSA`, `WOLFSSL_NO_RSA_SW`, or another explicit
  `WOLFSSL_S32K3_*` gate is defined; defining alone disables TRNG, SHA, AES,
  CMAC, ECC, and SHE offload; ignored/undefined with `NO_RSA`; `#error` with
  `WC_HSE_NO_ALLOC`, `WOLF_CRYPTO_CB_ONLY_RSA`, or `WOLFSSL_NO_RSA_SW`)
- `WOLFSSL_S32K3_DO_NOT_USE_RSA_SIGN` / `_VERIFY` (default: off): Opt out of HSE
  RSA private-op or public-op CryptoCB offload (`DO_NOT_USE_RSA_SIGN` auto-set
  under `WOLFSSL_RSA_VERIFY_ONLY`, `WOLFSSL_RSA_PUBLIC_ONLY`, or
  `WOLFSSL_TINY_TLS13_CERT && WOLFSSL_TINY_TLS13_RSA_VERIFY`; with
  `DO_NOT_USE_RSA_SIGN`, private ops on HSE-bound keys with empty SW `d` fail
  closed with `MISSING_KEY`; with `DO_NOT_USE_RSA_VERIFY`, public ops return
  `CRYPTOCB_UNAVAILABLE` and fall back to software using RAM-resident `n` / `e`)
- `WOLFSSL_S32K3_RSA_NATIVE_KEYGEN` (default: off): Generate RSA keypairs
  natively inside HSE (returning `n` via `pModulus`, no `EXPORT_KEY` needed)
  instead of SW keygen + import
- `WC_HSE_RSA_KEYGEN_RETRIES` / `_RETRY_DELAY` (default: `10U` / `1000000U`):
  Outer retry budget (`> 0`, `#error` if `0`; compounds with
  `WC_HSE_RNG_RETRY_MAX` for up to `RETRIES * WC_HSE_RNG_RETRY_MAX` HSE
  attempts) and bare-metal spin iterations between HSE-native RSA keypair
  generation retries (`XYIELD()` is called once per retry when defined)
- `WOLFSSL_S32K3_SHE` (default: auto): Enable HSE SHE (`SHE_LOAD_KEY`,
  `SHE_GET_ID`, extended groups 0-4; additive — does not disable
  TRNG/SHA/AES/CMAC/ECC/RSA; requires `WOLFSSL_SHE`, AES-CBC,
  CMAC/`HAVE_CMAC_KDF`, AES-direct or deriving mode, `!NO_WC_SHE_IMPORT_M123`,
  `!WC_HSE_NO_ALLOC`, and `HSE_SPT_SHE` in HSE headers; forces
  `WOLFSSL_SHE_EXTENDED`, `WOLF_PRIVATE_KEY_ID`, and `NO_WC_SHE_LOADKEY_TEST`
  when `WC_USE_DEVID` is set without `WC_TEST_SHE_LOADKEY_ID`; defines
  `WC_HSE_CATALOG_SHE` unless `WC_HSE_NO_CATALOG_SHE` is set; explicit
  `WOLFSSL_S32K3_SHE` fails with `#error` without `HSE_SPT_SHE`; `#error` with
  `WC_HSE_NO_ALLOC`)
- `WC_HSE_CATALOG_SHE` (default: off, or auto when `WOLFSSL_S32K3_SHE` is
  active): Select SHE-first HSE key-catalog layout (5 NVM SHE groups, 1 RAM SHE
  group, shifted RAM/NVM group offsets); auto-defined when `WOLFSSL_S32K3_SHE`
  is active unless `WC_HSE_NO_CATALOG_SHE` is set
- `WC_HSE_NO_CATALOG_SHE` (default: off): Opt out of automatic
  `WC_HSE_CATALOG_SHE` group shifting when `WOLFSSL_S32K3_SHE` is active
- `WC_S32K3_SHE_EXT_KDF_ENC_C` / `_MAC_C` (default: via `wc_s32k3_hse_ext.h`):
  Optional opaque 4x16-byte KDF input constants (`CENC` / `CMAC`) for extended
  SHE NVM groups 1–4 (`KEY_11`–`KEY_50`; `hal_nxp` / `nxp-mcuxpresso/ele_hseb`
  `hse_srv_she_cmds.h`), supplied via umbrella drop-in `wc_s32k3_hse_ext.h`
  (`WC_S32K3_HSE_EXT_HEADER`) or direct defines; without them, standard HIS-SHE
  1.1 group 0 works out of the box and extended groups 1–4 fail closed with
  `BAD_FUNC_ARG`
- `WOLFSSL_S32K3_SW_GEN_DEVID` (default: `WOLFSSL_S32_DEVID + 1` (`10`)):
  Default devId for optional pure-SW `s32k3_she_source_cryptocb` (`#error` if
  colliding with HSE devIds)
- `WC_HSE_CMAC_INPUT_MAX_SIZE` (default: `1792U`): Max bytes per HSE CMAC
  streaming update chunk (`>= 16`, multiple of 16)
- `WC_HSE_FAST_CMAC_MAX_SIZE` (default: `255U`): Max message size for HSE Fast
  CMAC one-shot path (`1..255`)
- `WC_HSE_CBC_CHUNK_SIZE` / `_ECB_` / `_AEAD_` (default: `1792U`): Max bytes per
  HSE AES chunk (`>= 16`, multiple of 16; also bounds CryptoCB GCM bounce AAD)
- `WC_TEST_FORMAT_KEY_CATALOGS` (default: off): Enable `NVM_Catalog` /
  `RAM_Catalog` (`wc_HSE_TestNvmCatalog` / `wc_HSE_TestRamCatalog`),
  `wc_HSE_FormatNvmKeyCatalog()` (`wc_HSE_FormatTestKeyCatalogs()`), and
  `WC_TEST_AES_*_ID` / `WC_TEST_CMAC_ID` / `WC_TEST_ECC_*_ID` /
  `WC_TEST_ECDH_*_ID` / `WC_TEST_RSA_*_ID` presets (`WC_TEST_RSA_PRIV_ID` /
  `PUB_ID` require `USE_CERT_BUFFERS_2048` or `_4096` on NVM slot 0 / RAM slot
  0; optional `WC_TEST_RSA_KEYGEN_2048_ID` / `_4096_ID` reserve dedicated NVM
  slot 1 for `wc_MakeRsaKey` tests without overwriting `WC_TEST_RSA_PRIV_ID`,
  while stock `test.c` binds slot 0; `WC_HSE_TEST_CATALOG_COMPACT`, defaulted
  under `FREERTOS`, trims `NVM_Catalog` / `RAM_Catalog` slots for smaller HSE
  SRAM while keeping group/preset macros available for custom catalogs)
- `WOLFSSL_S32K3_RNG_DIRECT` (default: off): Route `WC_ALGO_TYPE_RNG` directly
  to HSE
- `WOLFSSL_S32K3_AUTO_REGISTER` (default: off): Register HSE during
  `wolfCrypt_Init()` (set `HSE_INIT_TIMEOUT > 0` if HSE may still be booting)
- `WC_HSE_SINGLE_THREADED` (default: auto (`SINGLE_THREADED`)): Compile out FIFO
  ticket locks and per-MU mutexes; serialize on `wolfSSL_CryptHwMutex`
- `WC_HSE_DISABLE_IRQ` (default: off): Use polling instead of MU RX interrupts
- `WC_HSE_MU_IRQ_PRIO` (default: `8U`): NVIC priority for `HSE_MU0_RX_IRQn` /
  `HSE_MU1_RX_IRQn`
- `HSE_INIT_TIMEOUT` (default: `0U`): Poll iterations waiting for
  `HSE_STATUS_INIT_OK` in `wc_HSE_Init()` (`0` = single non-blocking check)
- `HSE_MU_TIMEOUT` (default: `10000000U`): MU TX/RX polling and bounded MT
  acquire iteration budget (override in ticks, e.g. `5000U`, when `XYIELD()`
  sleeps)
- `WC_HSE_MU_IRQ_TIMEOUT` (default: `20 * WC_HSE_MU_TIMEOUT`): Bounded IRQ-mode
  RX wait iteration budget (scaled 20x vs APB polling for bare-metal spin loops;
  override directly in RTOS ticks when `XYIELD()` sleeps)
- `WC_HSE_RNG_INIT_TIMEOUT` (default: `WC_HSE_MU_TIMEOUT`): Poll iterations
  waiting for `HSE_STATUS_RNG_INIT_OK` after `HSE_SRV_RSP_RNG_INIT_IN_PROGRESS`
- `WC_HSE_DFLASH_TIMEOUT` (default: `WC_HSE_MU_TIMEOUT`): Poll iterations
  waiting for Flash `MCRS.DONE`
- `WC_HSE_RNG_RETRY_MAX` (default: `3`): Total attempts (`>= 1`) for transient
  RNG-init/busy retries (`hse_srv_random.h`)
- `WC_HSE_RNG_RETRY_SRV_USES_RNG` (default: built-in list): Override predicate
  `(srvId)` selecting which HSE services retry on transient RNG errors
- `WC_HSE_DFLASH_SRV_EXTRA` (default: unset): Additive predicate `(srvId)`
  adding extra service IDs that wait on Flash `MCRS.DONE`
- `WC_S32K3_HSE_EXT_HEADER` (default: auto (`wc_s32k3_hse_ext.h`)): Optional
  vendor extension umbrella header auto-detected via `__has_include()` in both
  `hse_settings.h` and `hse_port.h`
- `WC_HSE_RNG_MAX_SIZE` (default: `512`): Max bytes per single HSE
  `GET_RANDOM_NUM` request
- `WC_HSE_MU_DEFAULT` (default: `0`): Default MU instance used by non-`_ex` HAL
  wrappers
- `WC_HSE_AUTO_SCAN_FIRST` / `_LAST` (default: `1` / `3`): Channel span scanned
  by `WC_HSE_CHANNEL_ANY` (channel 0 is admin)
- `WC_HSE_ENABLE_SHARED_MEM` (default: off): Place descriptors in static
  `.non_cacheable_bss` instead of heap
- `HSE_SHARED_MEM_ADDR` / `_CHUNK_SIZE` (default: `0x20440000UL` / `4096U`):
  Compatibility constants for configurations naming a fixed shared-memory window
- `WC_HSE_ADMIN_CHANNEL` (default: off): Allow MU channel 0 (admin) in
  shared-memory mode
- `WC_HSE_DMA_REACHABLE_BASE` / `_END` (default: unset): Enable
  `wc_HSE_CanDma()` and `_native[_ex]` reachability/32B-alignment checks
  (RNG/SEED still DMA into port-owned quarantined bounce buffers for timeout
  safety)
- `WC_HSE_NO_ALLOC` (default: off): Compile out heap output bounce path (all RNG
  HAL and CryptoCB RNG/SEED APIs use static 64-byte per-(MU, channel)
  `WC_HSE_NC_ATTR` bounce slots; incompatible with `WOLFSSL_S32K3_SHA`,
  `WOLFSSL_S32K3_CMAC`, `WOLFSSL_S32K3_ECC`, `WOLFSSL_S32K3_RSA`, and
  `WOLFSSL_S32K3_SHE`, and with `WOLFSSL_S32K3_AES` unless
  `WC_HSE_DISABLE_CACHE_MANAGEMENT` and `WC_HSE_ZERO_COPY_ENABLED` are set; AES
  still allocates `devCtx` and small `hseKeyInfo_t` bounce buffers); pair with
  `WC_HSE_ENABLE_SHARED_MEM` for fully heap-free RNG/SEED operation
- `WC_HSE_NO_DFLASH_WAIT` (default: off): Skip Flash `MCRS.DONE` wait before
  NVM-touching HSE services
- `WC_HSE_FLASH_MCRS_ADDR` / `_DONE` (default: `IP_FLASH->MCRS` /
  `FLASH_MCRS_DONE_MASK`): Override Flash MCRS register address and DONE mask
  (skips `S32K3xx_FLASH.h` when both are set)
- `WC_HSE_FSR_HSE_STATUS_MASK` / `_SHIFT` / `_CHANNEL_MASK` (default:
  `0xFFFF0000UL` / `16U` / `0x0000FFFFUL`): MUB `FSR` status/channel bitfield
  masks
- `IP_MU_1__MUB_BASE` (default: `0x404EC000UL`): Fallback MU1 MUB base address
  used only if the selected S32K3 MU header omits it (override when targeting
  other S32K3 derivatives via `WC_HSE_PORT_INCLUDE_HEADERS_S32K_MU`)
- `MU_FSR_OFFSET` / `MU_TSR_OFFSET` / `MU_RSR_OFFSET` / `MU_TR_OFFSET` /
  `MU_RR_OFFSET` (default: `0x104` / `0x124` / `0x12C` / `0x200` / `0x280`):
  Override S32K3 MUB register offsets when targeting a different MU layout
- `MU_REG_READ32` / `MU_REG_WRITE32` (default: volatile MMIO): Override 32-bit
  MU register accessors (used by host mock-MU tests)
- `WC_S32K3_MUTEX_LOCK` / `_UNLOCK` (default: no-op): Reserved mutex hook macros
  for out-of-tree backends
- `WC_HSE_CACHE_CLEAN` / `_INVALIDATE` (default: RTD `Cache_Ip_*`): Override
  D-cache clean/invalidate shims for non-RTD BSPs (`Cache_Ip.h` is skipped when
  both are user-defined)
- `WC_HSE_DISABLE_CACHE_MANAGEMENT` (default: off): Make D-cache ops no-ops and
  relax the `wc_HSE_CanDma()` 32B alignment check (**only valid when D-cache is
  disabled or all DMA memory is non-cacheable**)
- `WC_HSE_PUBLIC` / `WOLFSSL_S32K3_HSE_PUBLIC` (default: off): Export low-level
  `wc_HSE_*` / `wc_MU_*` HAL APIs (hidden by default)
- `XYIELD()` (default: `((void)0)`): Optional wait-loop yield hook (recommended
  in mixed-priority RTOS builds; when using a sleeping yield such as
  `vTaskDelay(1)` or `k_msleep(1)`, also set `HSE_MU_TIMEOUT` and
  `WC_HSE_MU_IRQ_TIMEOUT` in ticks)
- `WOLFSSL_S32K3_PRINTF` (default: off): Enable UART `wc_s32k3_printf()`
  (`CDD_Uart`, or `Lpuart_Uart_Ip` with `WOLFSSL_S32K3_PRINTF_LPUART_IP`); maps
  `XPRINTF` unless already defined; call `wc_s32k3_printf_init()` once before
  tasks start for mutex serialization
- `WC_PRINTF_UART_CHANNEL` / `PRINTF_UART_CHANNEL` (default: `3`): UART
  channel/instance used by `wc_s32k3_printf()`
- `WC_S32K3_PRINTF_BUF_SIZE` (default: `256`): Stack buffer size in bytes for
  `wc_s32k3_printf()` (max `WC_S32K3_PRINTF_BUF_SIZE - 1` formatted chars)
- `WC_S32K3_UART_TIMEOUT` (default: `0xFFFFFFFFUL`): Synchronous UART transmit
  timeout passed by `wc_s32k3_printf()`
- `WOLFSSL_S32K3_RTC` (default: off): Enable `wc_s32k3_current_time()`
  (seconds) and `current_time()` (`WOLFSSL_USER_CURRTIME`, scaled to
  microseconds when `BENCH_MICROSECOND` is defined); does not wire `XTIME`
- `WC_S32K3_NO_CURRENT_TIME` (default: off): Suppress the global
  `current_time()` wrapper under `WOLFSSL_S32K3_RTC` when another module already
  defines it
- `WC_S32K3_RTC_CLOCK_HZ` / `RTC0_INST` (default: `32000UL` / `0U`): RTC clock
  frequency (Hz) and peripheral instance

> Note: `hse_port.h` provides overridable default RAM/NVM slot macros:
> `WC_HSE_RAM_AES_128_KEY_*`, `WC_HSE_RAM_AES_256_KEY_*`,
> `WC_HSE_RAM_ECC_PAIR_P256_*` (`CATALOG`/`GROUP`/`SLOT`, default group
> `1 + WC_HSE_RAM_SHE_GROUPS`), `WC_HSE_NVM_RSA_PAIR_2048_*` (NVM group
> `0 + WC_HSE_NVM_SHE_GROUPS`), `WC_HSE_RAM_ECC_PUB_P256_*` (group `2 + SHE`),
> `WC_HSE_RAM_ECC_PAIR_P521_*` (group `3 + SHE`), `WC_HSE_RAM_ECC_PUB_P521_*`
> (group `4 + SHE`), `WC_HSE_RAM_RSA_PUB_2048_*` (group `5 + SHE`),
> `WC_HSE_RAM_RSA_PUB_4096_*` (group `6 + SHE`),
> `WC_HSE_RAM_SHARED_SECRET_P256_GROUP` (group `7 + SHE`),
> `WC_HSE_RAM_SHARED_SECRET_P521_GROUP` (group `8 + SHE`), and
> `WC_HSE_NVM_RSA_PAIR_4096_*` (NVM group `1 + WC_HSE_NVM_SHE_GROUPS`;
> legacy `WC_HSE_RAM_RSA_PAIR_{2048,4096}_{CATALOG,SLOT}` aliases also point
> to NVM). Under `WC_HSE_TEST_CATALOG_COMPACT`, `NVM_Catalog`/`RAM_Catalog`
> omit the extra `ECC_PUB`, P-521, `RSA_PUB`, and 4096-bit RSA groups.
> Overrides must match the catalogs passed to `wc_HSE_FormatKeyCatalogs*()`;
> note that the `WC_TEST_*_ID` presets in `hse_settings.h` use fixed default
> test-catalog group indices and do not track custom `WC_HSE_*` slot overrides.
> Out-of-tree extensions can plug in settings and extra catalog entries via
> `wc_s32k3_hse_ext.h` (or `WC_S32K3_HSE_EXT_HEADER`) and
> `WC_HSE_RAM_CATALOG_EXTRA_ENTRIES`.

#### Debugging switches

All debug print macros require `WOLFSSL_S32K3_PRINTF`:
`WOLFSSL_S32K3_DEBUG`, `WOLFSSL_HSE_DEBUG`, `WOLFSSL_HSE_SRVRSP_DEBUG`,
`WOLFSSL_S32K3_DEBUG_CRYPTOCB`, `WOLFSSL_S32K3_WARN_SW_FALLBACK`,
`S32K3_DEBUG_VERBOSE` (enables the three main debug flags), and
`WOLFSSL_S32K3_NO_RNG_PRINT` (suppresses per-call CryptoCB RNG trace).
`WOLFSSL_S32K3_DEBUG_TICKETS` (MT builds only) exposes ticket-lock and
channel-saturation test counters under `WC_HSE_PUBLIC`.

### Hardware, memory, and RTOS notes

- **D-cache, heap placement, and DMA alignment:** The wolfSSL heap must reside
  in HSE-reachable SRAM (e.g., `int_sram` at `0x20400000`), never DTCM
  (`0x20000000`) or ITCM, which HSE DMA cannot access. Internal bounce buffers,
  heap descriptors, and attribute buffers are allocated with 32-byte line
  alignment and line-multiple padding (`WC_HSE_CACHE_LINE_BYTES = 32U`) so
  `DCIMVAC` invalidations never touch neighboring heap metadata. When
  `WC_HSE_DMA_REACHABLE_BASE` / `_END` are set, `wc_HSE_CanDma()` requires both
  pointer and length to be 32-byte aligned inside `[BASE, END)`; RNG/SEED still
  DMA into port-owned quarantined bounce buffers (heap, or static per-channel
  `WC_HSE_NC_ATTR` slots under `WC_HSE_NO_ALLOC`) so late DMA on timeout never
  targets caller memory.
- **Non-cacheable linker section:** Defining `WC_HSE_ENABLE_SHARED_MEM` places
  static MU descriptors in `WC_HSE_NC_SECTION` (default `".non_cacheable_bss"`).
  Your linker script and MPU configuration must place that input section in
  HSE-reachable non-cacheable RAM (for projects using NXP RTD linker scripts,
  you can define `#define WC_HSE_NC_SECTION ".mcal_bss_no_cacheable"` instead
  of adding a new `*(.non_cacheable_bss)` rule).
- **MU1 activation and D-flash interlock:** MU1 must be enabled in HSE (e.g.
  via `wc_HSE_MuInit(1)` on MU0) before
  submitting requests to it (otherwise set `WC_HSE_NUM_MU_INSTANCES 1`). Before
  sending NVM-touching HSE services (unless `WC_HSE_NO_DFLASH_WAIT` is defined),
  the port polls `FLASH->MCRS.DONE` to avoid colliding with an already-running
  data-flash write/erase; the application must also avoid starting a data-flash
  write/erase while an HSE NVM request is in flight.
- **Interrupts vs polling, MU ownership, and timeout recovery:** On first use,
  `wc_HSE_Init()` claims exclusive ownership of MU interrupt enable registers
  (`TCR`, `GIER`, `RCR`) on all configured MUs (`0..WC_HSE_NUM_MU_INSTANCES-1`),
  clearing them before (in default IRQ mode) installing `wc_HSE_MU0_IRQHandler`
  / `wc_HSE_MU1_IRQHandler` at `WC_HSE_MU_IRQ_PRIO` (default `8U`) and unmasking
  only the configured auto-scan span. Callers must not invoke HSE services with
  interrupts masked at or above `WC_HSE_MU_IRQ_PRIO`, and another HSE driver
  sharing the same MU must use polling rather than MU RX/sys-event IRQs. The ISR
  masks `RSR` with `RCR` so it never drains polled channels owned by another
  driver (such as admin channel 0). Both IRQ mode (bounded by
  `WC_HSE_MU_IRQ_TIMEOUT`) and polling mode (`WC_HSE_DISABLE_IRQ`, bounded by
  `HSE_MU_TIMEOUT`) return `WC_HSE_SRV_RSP_TIMEOUT` on timeout without blindly
  retrying. When an in-tree service call times out, the port quarantines that
  `(mu, channel)` slot and parks its heap descriptor / DMA bounce buffer instead
  of freeing them while HSE may still be performing DMA. Any subsequent request
  submitted to a quarantined channel before re-acquisition is rejected without
  sending (`wc_HSE_SendServiceRequest()` returns `-1` /
  `WC_HSE_SRV_RSP_GENERAL_ERROR`, and `wc_HSE_PrepareDescriptor_ex()` returns
  `NULL` in shared-memory mode so the static descriptor slot is untouched);
  release and re-acquire the channel via `wc_MU_AcquireChannel()` to recover.
  Subsequent `wc_MU_AcquireChannel()` calls fail over to another clean channel
  (`WC_HSE_CHANNEL_ANY`) and automatically drain the late response, zeroize,
  flush D-cache back to SRAM, and free the parked buffers once HSE completes
  (`wc_S32K3_CryptoCb_UnRegisterDevice()` also runs a best-effort reclaim
  sweep). Any non-NULL `heap` hint passed to RNG/HAL functions must remain valid
  until quarantined channels are reclaimed. CryptoCB `WC_ALGO_TYPE_SEED` and all
  non-zero-copy RNG paths DMA exclusively into port-owned quarantined bounce
  buffers (heap or, under `WC_HSE_NO_ALLOC`, static per-channel
  `WC_HSE_NC_ATTR`) so timeouts never leave late HSE DMA writing into
  caller-owned memory. When zero-copy is enabled (both `WC_HSE_DMA_RAM_BASE`
  and `WC_HSE_DMA_RAM_END` defined), DMA-eligible output buffers passed to
  `*_native` or auto-mode RNG APIs are written directly by HSE and must remain
  valid until the timed-out request drains.
- **Transport lifecycle:** `wolfCrypt_Init()` initializes the MU transport
  (`wc_HSE_Init()`), and `wolfCrypt_Cleanup()` tears it down (`wc_HSE_DeInit()`,
  masking MU interrupts, running a best-effort reclaim sweep, and freeing
  per-MU mutexes in multi-threaded builds); a subsequent `wolfCrypt_Init()`
  reinitializes it. The optional `wc_s32k3_printf_init()` UART mutex is a
  separate one-time process-lifetime resource preserved across cleanup.
- **Multi-threading:** When `SINGLE_THREADED` is not defined, each MU manages
  its data channels (1..3) and streams (0..1) independently via FIFO ticket
  locks and per-MU mutexes, enabling up to 6 concurrent MU operations across
  MU0 + MU1. `XYIELD()` defaults to a no-op; in RTOS builds with mixed task
  priorities, define `XYIELD()` in `user_settings.h` (e.g. `vTaskDelay(1)` or
  `k_msleep(1)`, paired with tick-scaled `HSE_MU_TIMEOUT` /
  `WC_HSE_MU_IRQ_TIMEOUT`) so lower-priority ticket holders can make progress
  under priority preemption.
- **RTC and `XTIME`:** `WOLFSSL_S32K3_RTC` enables `WOLFSSL_USER_CURRTIME`
  (`current_time()`) for benchmarks only. It intentionally does not map `XTIME`
  to `wc_s32k3_time()`, because the 32-bit RTC counter is a free-running uptime
  counter (~37.3 h wrap at 32 kHz) rather than calendar time.
- **Symbol visibility:** Low-level `wc_HSE_*` and `wc_MU_*` APIs are compiled
  as `WOLFSSL_LOCAL` and hidden from public headers unless `WC_HSE_PUBLIC`
  (or `WOLFSSL_S32K3_HSE_PUBLIC`) is defined. Publicly exported symbols by
  default are `wc_S32_CryptoCb`, `wc_S32K3_CryptoCb_RegisterDevice`,
  `wc_S32K3_CryptoCb_UnRegisterDevice`, the MU IRQ handlers (unless
  `WC_HSE_DISABLE_IRQ`), the optional UART/RTC helpers when
  `WOLFSSL_S32K3_PRINTF` (`wc_s32k3_printf`, `wc_s32k3_printf_init`) or
  `WOLFSSL_S32K3_RTC` (`wc_s32k3_current_time`, `wc_s32k3_time`,
  `wc_s32k3_rtc_get_counter`, `current_time`) is enabled, and the optional
  pure-SW SHE source-side helpers (`s32k3_she_source_cryptocb`,
  `s32k3_she_source_set_group_kdf`, `s32k3_she_source_slot_to_keyid`) when
  `s32k3_she_source_cb.c` is compiled.

## Support

For questions please email support@wolfssl.com
