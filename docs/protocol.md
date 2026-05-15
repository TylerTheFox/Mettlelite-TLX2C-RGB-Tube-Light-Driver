# Mettle TLX2C BLE Broadcast Protocol — Technical Specification

Reverse-engineered specification of the BLE broadcast protocol used by
Mettlelite-family stage lights (verified against TLX2C, expected to work
across the rest of the line — TLX2, TLX1, etc. — that share the broadcast
firmware). Source material: decompiled MettleLite Android APK
(`cn.mettlecorp.smartlight` v1.2.6) cross-referenced byte-for-byte against
HCI snoop captures of the official app driving a real fixture.

The light is a **passive listener**. It never advertises, never connects,
never pairs, never responds. To control it you put the correct bytes
on-air as a BLE advertisement and the light reacts. There is no
acknowledgement and no error reporting; reliability is achieved by
broadcasting each command long enough to cover several BLE radio
rotations (~1 second is comfortable).

---

## 1. Radio Layer

| Requirement | Value | Notes |
|---|---|---|
| PDU type | `ADV_NONCONN_IND` (legacy, type 0x02) | Extended ADV_EXT_IND was tested and does NOT work — the tube's scanner filters specifically for legacy non-connectable. |
| Channels | 37, 38, 39 | Standard primary advertising channels. |
| Address type | Random (resolvable or static) or Public | Address is not bound to any fixture; the light identifies commands purely by channel-password (see §6). |
| Advertising interval | No specific requirement | The phone uses ~100 ms; 1 second of hold-time at BlueZ's default ~1.28 s interval is plenty. |
| Manufacturer Company ID | `0x3A3A` (14906) | Unregistered/placeholder vendor ID — be aware it could collide with another vendor in the wild. |

**Critical:** BLE 5 extended advertising (ADV_EXT_IND) is NOT compatible.
The TLX2C ignores it even with byte-identical payload. Use legacy
ADV_NONCONN_IND.

---

## 2. Advertisement Data Layout

The on-air AD section is exactly two AD records, in this order:

```
+-----+------+-----------+
| 02  |  01  |    01     |          <- Flags AD
+-----+------+-----------+
+-----+------+-----------+---------------+
| LL  |  FF  |  3A   3A  | <ciphertext>  |   <- Manufacturer Data AD
+-----+------+-----------+---------------+
```

| Field | Size | Value | Meaning |
|---|---|---|---|
| Flags AD length | 1 | `0x02` | Two bytes follow. |
| Flags AD type | 1 | `0x01` | AD type = Flags. |
| Flags AD value | 1 | **`0x01`** | LE Limited Discoverable Mode. Must be exactly 0x01 — NOT 0x06; BR/EDR-Not-Supported MUST NOT be set or the tube filters it out. |
| Mfg AD length | 1 | `1+2+N` | 1 (type) + 2 (company ID) + N (ciphertext bytes). |
| Mfg AD type | 1 | `0xFF` | AD type = Manufacturer Specific Data. |
| Company ID | 2 | `0x3A 0x3A` | Little-endian — wire order is `3A 3A`. |
| Ciphertext | N | (see §3+) | PC1-encrypted command, length varies by feature type. |

A complete RGB-red command for channel 4 (16-byte ciphertext) is 23 bytes
of AD data: `02 01 01 13 FF 3A 3A <16 bytes ciphertext>`.

---

## 3. Plaintext Packet Format

Before encryption, the command is built up as:

```
+---------+--------------+-------------+--------------+
|  HEAD   |    MIDDLE    | LOOP_INDEX  |   PASSWORD   |
| 2 bytes |   3..16 b    |   1 byte    |   6 bytes    |
+---------+--------------+-------------+--------------+
```

| Field | Size | Notes |
|---|---|---|
| HEAD | 2 | Always `4F 65` (HEAD_MOBILE) for commands phone-to-light. The light's own status broadcasts use `B1 7D` (HEAD_LIGHT); handshake/pairing uses `2A C8` (HEAD_HANDSHAKE). |
| MIDDLE | 3..16 | Mode/feature header + feature payload. See §4. |
| LOOP_INDEX | 1 | Sequence counter, **1..32 then wraps to 1**. Each command increments. Skipping or duplicating values is harmless; this is just replay-protection chaff. |
| PASSWORD | 6 | ASCII `"CZMT"` + 2 ASCII digits of channel (00..99). E.g. channel 4 → `43 5A 4D 54 30 34` (`"CZMT04"`). |

### Final encryption step

After assembly, the plaintext is **byte-reversed** before PC1 encryption:

```python
plaintext = HEAD + MIDDLE + LOOP_INDEX + PASSWORD
reversed_plain = plaintext[::-1]
ciphertext = PC1.encrypt(reversed_plain)
```

This means the first 6 bytes of any ciphertext on a given channel are
*identical across all messages* (they encrypt the reversed `PASSWORD`
section, which is the same for every command on that channel). Useful
fingerprint for channel detection in sniffers.

---

## 4. MIDDLE Section

```
+--------+----------+----------+---------------------+
| byte 0 |  byte 1  |  byte 2  |  bytes 3..N         |
|  TAG   | PKG|LEN  | INTVALUE |  feature payload    |
+--------+----------+----------+---------------------+
```

### Byte 0 — TAG

`(MODE << 3) | CONTROL_FLAG | FEATURE_TYPE`

- `MODE` is one of four 2-bit values (already pre-shifted in the table below).
- `CONTROL_FLAG` is always `0x60` for commands.
- `FEATURE_TYPE` is the low 3 bits — what kind of payload follows.

| Mode | Value | Use |
|---|---|---|
| `ALL` | 0 | Broadcast to every light on the channel. **This is what you want for "set all lights" commands.** |
| `RESERVE` | 8 (`1 << 3`) | Reserved, unused. |
| `SINGLE` | 16 (`2 << 3`) | Address a single fixture by serial. Mostly used during pairing. |
| `GROUP` | 24 (`3 << 3`) | Address a sub-group within the channel. `INTVALUE` carries the group index. |

| Feature Type | Value | Payload size | Use |
|---|---|---|---|
| `RESERVE_A` | 0 | — | Reserved. |
| `CCT` | 1 | 1 or 2 bytes | Color temperature + brightness. **Also used as the canonical "set power" command** (CCT power_pct = 0 turns off; > 0 turns on). |
| `HSI` | 2 | 4 bytes | Full-color HSI. Used for RGB commands (convert RGB→HSI first). |
| `RGBW` | 3 | 4 bytes | Rare — TLX2/TLX2C don't appear to use this. |
| `GEL` | 4 | 2 bytes | One of 48 built-in gel filter presets. |
| `EFX` | 5 | varies | Built-in effects (strobe, candle, etc.). |
| `PIXEL` | 6 | varies | Per-pixel addressing (mainly for TLX-line panels with multiple zones). |

### Byte 1 — PKG | LEN

`(PACKAGE_NUMBER << 4) | (len(feature_payload) + 1)`

- `PACKAGE_NUMBER` is always 0 for single-packet commands. The protocol
  has multi-packet provisions but we've never seen them in practice.
- The low nibble is `len(payload) + 1`. The +1 is a quirk of the
  reference implementation; just match it.

### Byte 2 — INTVALUE

- `0` when `MODE = ALL`.
- Group index (0..15) when `MODE = GROUP`.
- Per-fixture serial byte for `SINGLE`.

### Bytes 3..N — Feature Payload

See §5 for each feature type's encoding.

---

## 5. Feature Payloads

### 5.1 CCT — color temperature + brightness (and also "power")

Payload is 1 or 2 bytes:

```
+-------------+-------------+
|  POWER_PCT  |   ADV_CCT   |     <- ADV_CCT optional
+-------------+-------------+
   0..100         0xNN
```

| Byte | Range | Meaning |
|---|---|---|
| POWER_PCT | 0..100 | Brightness percentage. **0 = OFF.** This is the canonical way to turn a Mettle light off — there's no separate power command. |
| ADV_CCT | optional | Encoded Kelvin temperature. Omit for a pure brightness/power command that keeps the current CCT. |

The Kelvin → ADV_CCT encoding:

```
ADV_CCT = ((kelvin - 2000) // 50) + 77
```

Supported Kelvin range: 2000 K (warm) to ~12000 K. Each step of 1 in
ADV_CCT corresponds to 50 K. The +77 offset is to avoid collision with
the protocol's 213 (`0xD5`) ZERO_SENTINEL value at the lower end.

**Examples**

| Action | Bytes |
|---|---|
| Power off | `00` |
| 100% brightness, keep CCT | `64` |
| 50% brightness, keep CCT | `32` |
| 100% brightness, 5600 K (daylight) | `64 95` (149 = (5600-2000)/50 + 77) |
| 100% brightness, 3200 K (tungsten) | `64 65` (101 = (3200-2000)/50 + 77) |

### 5.2 HSI — hue/saturation/intensity (and RGB)

Payload is 4 bytes, in this order:

```
+-----------+-----------+-----------+-----------+
| INTENSITY | SATURATION|  HUE_HI   |  HUE_LO   |
+-----------+-----------+-----------+-----------+
    0..100      0..100      hue >> 8    hue & 0xFF
```

| Byte | Range | Notes |
|---|---|---|
| INTENSITY | 0..100 | Same as CCT brightness — 0 turns the light off. |
| SATURATION | 0..100 | 0 = white-mode (CCT-controlled), 100 = full saturation. |
| HUE_HI | byte | High byte of 16-bit hue. |
| HUE_LO | byte | Low byte of 16-bit hue. |

**Hue value:** 0..360 degrees with two special cases:

- `hue = 360` is encoded as `hue_hi=0, hue_lo=0` (rolls over).
- `hue = 213` (= ZERO_SENTINEL) is remapped to `361` internally — the
  Java reference does `if (h == 213) h = 361;` to avoid collision with
  the wire-level zero sentinel.

**RGB → HSI conversion** (matches `rgb_to_hsi()` in this package):

```python
def rgb_to_hsi(r, g, b):
    rf, gf, bf = r/255, g/255, b/255
    cmax, cmin = max(rf,gf,bf), min(rf,gf,bf)
    delta = cmax - cmin
    if   delta == 0:    h = 0
    elif cmax == rf:    h = 60 * (((gf-bf)/delta) % 6)
    elif cmax == gf:    h = 60 * (((bf-rf)/delta) + 2)
    else:               h = 60 * (((rf-gf)/delta) + 4)
    s = 0 if cmax == 0 else (delta/cmax) * 100
    i = cmax * 100
    return int(round(h)) % 360, int(round(s)), int(round(i))
```

**Examples**

| Color | HSI | Payload bytes |
|---|---|---|
| RGB red `(255, 0, 0)` | `H=0, S=100, I=100` | `64 64 00 00` |
| RGB green `(0, 255, 0)` | `H=120, S=100, I=100` | `64 64 00 78` |
| RGB blue `(0, 0, 255)` | `H=240, S=100, I=100` | `64 64 00 F0` |
| RGB cyan `(0, 255, 255)` | `H=180, S=100, I=100` | `64 64 00 B4` |
| 50%-bright magenta | `H=300, S=100, I=50` | `32 64 01 2C` |

### 5.3 GEL — built-in filter presets

Payload is 2 bytes:

```
+------------+-----------+
|  POWER_PCT |  GEL_NUM  |
+------------+-----------+
   0..100       0..47
```

48 gel presets. Numbering matches the order in the Mettle app's gel
picker (top-left = 0). Mapping to real-world gel names (Rosco, Lee, etc.)
is in the APK's strings table but not reproduced here.

### 5.4 EFX, PIXEL, RGBW

These exist in the protocol but have not been characterized for TLX2C.
The relevant Java classes are `EFXFeature`, `PixelFeature`, `RGBWFeature`
in the decompiled APK if you need them.

---

## 6. Channel as Password

A "channel" in the Mettle app is a 0..99 group number the user sets in
the phone UI. It is **not** an RF channel — it's a logical group ID
baked into the ciphertext. Multiple physical fixtures listening on the
same channel respond together; that's the only grouping mechanism.

The channel is encoded as `"CZMT"` + two ASCII digits and appended to
the plaintext before encryption. The light decrypts every broadcast it
sees with cid=0x3A3A and accepts only those whose recovered password
tail matches its configured channel. Wrong channel → silently ignored.
There is no channel-zero / broadcast-to-all mechanism; you must know the
channel.

This also means **anyone in radio range can control the light** — there
is no key per device. The PC1 key is a global constant (§7); the
"channel password" is the only access control and it's six ASCII
characters.

---

## 7. PC1 Cipher

PC1 (Pukall Cipher 1) — a small stream cipher. The Mettle Android app
uses it as `cn.mettlecorp.smartlight.PC1`. Our port lives in `mettle/pc1.py`.

### Key

A hardcoded 16-byte constant, identical on every Mettle device:

```
67 68 41 6E 47 7A 48 6F BD D0 61 6B 3F E7 AC 09
^^^^^^^^^^^^^^^^^^^^^^^^^
'C  h  A  n  G  z  H  o'  (first 8 bytes are ASCII, abbreviation for
                           "Changzhou", the company's home city)
```

In Python: `bytes([67, 104, 65, 110, 71, 122, 72, 111, 189, 208, 97, 107, 63, 231, 172, 9])`.

### Algorithm

PC1 is a state-mutating stream cipher. The working key `cle[]` is a
16-byte mutable copy of the constant key above. For each plaintext byte:

1. Run `assemble()` — 8 iterations of the inner `code()` routine that
   mix the working key bytes through a small state machine using
   16-bit unsigned arithmetic and the linear congruence constants
   20021, 346, +1.
2. Compute keystream byte as `cfc XOR cfd` where `(cfc, cfd)` are the
   high and low bytes of the final `inter` state word.
3. Output ciphertext byte: `plain XOR keystream`.
4. **Mutate the working key:** XOR every byte of `cle[]` with the
   plaintext byte just consumed. (This is what makes the cipher
   non-deterministic across messages — same key, same plaintext,
   different prior history gives different ciphertext.)

Decryption is identical except step 4 mutates `cle[]` with the
*recovered plaintext byte* instead of the ciphertext byte.

A complete reference implementation is in `mettle/pc1.py`; do not
reimplement from this description alone if you want byte-exact
compatibility — port from that file or the Java reference.

---

## 8. Encode → Encrypt → Broadcast (end-to-end)

```
                  user-supplied
                   ────────────
                 channel, mode,
                 feature type,
                 feature payload,
                 loop_index
                       │
                       ▼
      ┌─────────────────────────────────┐
      │ assemble plaintext              │
      │   HEAD_MOBILE                   │
      │ + MIDDLE (tag, len, intvalue,   │
      │           feature payload)      │
      │ + LOOP_INDEX (1..32)            │
      │ + "CZMT" + "{channel:02d}"      │
      └─────────────────────────────────┘
                       │
                       ▼
              reverse(plaintext)
                       │
                       ▼
                PC1.encrypt(...)       <- mutates internal key state;
                       │                  fresh _PC1 instance per message
                       ▼
              ciphertext (N bytes)
                       │
                       ▼
      ┌─────────────────────────────────┐
      │ wrap in AD blob:                │
      │   02 01 01                      │  Flags
      │   LL FF 3A 3A <ciphertext>      │  Mfg Data
      └─────────────────────────────────┘
                       │
                       ▼
              broadcast as legacy
              ADV_NONCONN_IND for
              ~1 s on channels 37/38/39
```

Increment `loop_index` after each broadcast: `loop_index = (loop_index % 32) + 1`.

---

## 9. Verified Sample Packets

Use these to validate any new implementation. All on channel 4. The
bundled `tests/test_vectors.py` checks all three.

### Power off (CCT, brightness = 0)

| Stage | Hex |
|---|---|
| HEAD | `4F 65` |
| MIDDLE (mode=ALL, ft=CCT, payload=`00`) | `61 02 00 00` |
| LOOP_INDEX | `01` |
| PASSWORD | `43 5A 4D 54 30 34` |
| plaintext | `4F 65 61 02 00 00 01 43 5A 4D 54 30 34` |
| reversed | `34 30 54 4D 5A 43 01 00 00 02 61 65 4F` |
| **ciphertext (=on-air mfg data after `3A 3A`)** | `3C FD BB 7B D6 4C` ‖ (8 bytes derived from cipher state) |

### RGB red (HSI 0/100/100, loop_index=1)

| Stage | Hex |
|---|---|
| HEAD | `4F 65` |
| MIDDLE (mode=ALL, ft=HSI, payload=`64 64 00 00`) | `62 05 00 64 64 00 00` |
| LOOP_INDEX | `01` |
| PASSWORD | `43 5A 4D 54 30 34` |
| **ciphertext** | `3C FD BB 7B D6 4C B9 44 97 06 B8 5D 19 B9 64 EF` |
| **on-air AD** | `02 01 01 13 FF 3A 3A 3C FD BB 7B D6 4C B9 44 97 06 B8 5D 19 B9 64 EF` |

### Phone-captured orange (CCT, 14-byte ciphertext from a real Mettle app broadcast)

| | Hex |
|---|---|
| on-air AD | `02 01 01 11 FF 3A 3A 3C FD BB 7B D6 4C BF AC 7E 47 E0 C8 EA 46` |

Note the first 6 ciphertext bytes are identical to the RGB-red example
above — proof of the channel-prefix fingerprint described in §3.

---

## 10. Implementation Notes

### BlueZ on Linux

You cannot use BlueZ's high-level `LEAdvertisement1` DBus interface for
this:

- `Type=broadcast` + `Discoverable=true` is rejected as mutually
  exclusive.
- `Type=peripheral` + `Discoverable=true` works but produces
  `Flags=0x06` (BlueZ unconditionally OR's in `BR/EDR Not Supported`),
  which the tube filters out.
- The experimental `Data` property refuses AD type `0x01` because BlueZ
  reserves Flags injection for its `Discoverable` mechanism.

Use the BlueZ mgmt socket directly. Open
`socket(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)` and bind it to
`HCI_CHANNEL_CONTROL` (3) via `libc.bind` (Python's `socket.bind` for
`BTPROTO_HCI` hardcodes channel = `HCI_CHANNEL_RAW`, so use ctypes).
Send the `Add Advertising` command (mgmt opcode `0x003E`) with our AD
blob, flags=0 (no auto-inject), and a short duration. See `mettle/broadcast.py`
for the reference implementation.

Requires `CAP_NET_ADMIN`. Systemd: `AmbientCapabilities=CAP_NET_ADMIN`.

### Windows / macOS

WinRT's `BluetoothLEAdvertisementPublisher` refuses to combine non-
connectable extended advertising with a Flags AD section (HRESULT
`0x80070057`), and there is no path through WinRT to emit legacy
ADV_NONCONN_IND with custom Flags. CoreBluetooth on macOS is also
gated — the public API doesn't expose enough to emit a custom Flags AD
in a non-connectable PDU. Both platforms are dead ends for this
protocol unless you go to user-mode HCI via a kernel-level workaround.

### Hardware

Pi 3 B+'s onboard BCM4345C0 radio is sufficient — the protocol is
legacy BLE 4.x, not BLE 5 extended. Any USB BLE dongle (CSR8510 etc.)
that BlueZ recognizes works too. The Realtek RTL8761BU dongle has a
firmware bug that crashes on `Add Extended Advertising Parameters`
with non-connectable + non-scannable, but that path is irrelevant for
Mettle (we use legacy).

### Latency

End-to-end through this driver on a Pi 3 B+:

- mgmt socket write + Command Complete event: ~5-15 ms
- Hold duration: 1 s (BlueZ auto-removes the advertisement)

Back-to-back commands on the same instance ID transparently replace
each other — they do not queue. The light reacts within ~150-300 ms of
the broadcast appearing on-air.

---

## 11. Security Considerations

- The PC1 key is a global constant baked into every device. Anyone who
  decompiles any Mettle app has it. Treat the channel-password as
  obfuscation, not encryption.
- The channel password space is 100 (00..99). Brute-forcing the
  channel by spraying broadcasts and watching for fixture response is
  trivial.
- There is no replay protection beyond the loop-index, which only
  cycles 1..32. Captured commands can be replayed indefinitely.
- In a contested RF environment (con floor, etc.), expect other
  devices on the same channel to be controlled simultaneously. There
  is no negotiation, no priority, no last-writer-wins guarantee
  beyond which advertisement the fixture happens to demodulate first.

If you need actually-private lighting, run on a channel nobody nearby
is using and accept that someone with a phone can still trample it.

---

## 12. References

| File | What it does |
|---|---|
| `mettle/pc1.py` | PC1 cipher port — verbatim from the decompiled `cn.mettlecorp.smartlight.PC1` class. |
| `mettle/packet.py` | Plaintext assembly, feature builders, RGB→HSI. |
| `mettle/broadcast.py` | Mgmt-socket emitter — Add Advertising command, lifecycle. |
| `tests/test_vectors.py` | Bit-exact cipher and packet vectors — round-tripped to verify any new implementation. |

Source material:

- MettleLite v1.2.6 APK, `cn.mettlecorp.smartlight.broadcast.{Broadcast, ControlBroadcast}`
- MettleLite v1.2.6 APK, `cn.mettlecorp.smartlight.PC1.{PC1Base, Encrypt, Decrypt}`
- HCI snoop captures of the official app driving a TLX2C on channel 4
- BlueZ source `tools/btmgmt.c` and `src/advertising.c`
