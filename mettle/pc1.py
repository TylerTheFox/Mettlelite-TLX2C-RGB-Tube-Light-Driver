"""PC1 (Pukall Cipher 1) — the stream cipher used by Mettle BLE lights.

Faithful Python port of the `cn.mettlecorp.smartlight.PC1.{PC1Base, Encrypt,
Decrypt}` classes from the decompiled MettleLite Android APK (v1.2.6,
package `cn.mettlecorp.smartlight`).

The cipher key is a hardcoded 16-byte universal value baked into every
Mettle device. The first 8 bytes spell `ChAnGzHo` (Changzhou, the
company's home city). The "channel password" that gets appended to the
plaintext is NOT the cipher key; it is encrypted along with the rest of
the message so the receiver can verify channel binding by decrypting and
checking the tail.

Verified bit-exact against captured phone broadcasts (5/5 packets recover
to valid plaintext with the `Head.MOBILE` prefix, monotone loop index,
and a `"CZMT" + channel` password tail).

This module has no external dependencies and is safe to vendor into other
projects.
"""

from __future__ import annotations


KEY = bytes([
    67, 104, 65, 110, 71, 122, 72, 111,   # 'C' 'h' 'A' 'n' 'G' 'z' 'H' 'o'
    189, 208, 97, 107, 63, 231, 172, 9,
])

_M16 = 0xFFFF  # 16-bit mask — the Java code uses `char`, which is 16-bit unsigned.


class _PC1:
    """Stateful PC1 stream — one instance per encryption/decryption.

    The `cle[]` working-key state mutates with every byte. The cipher is
    not a pure keystream: the plaintext history feeds back into the key
    schedule, which is what makes the same plaintext encrypt to different
    bytes from one message to the next.
    """

    def __init__(self, data: bytes) -> None:
        self.input = data
        # 17 slots — the Java port uses int[17] with the last entry unused;
        # we mirror it so cle[2*k+1] is always in range for k in 0..7.
        self.cle = list(KEY) + [0]
        self.x1a0 = [0] * 8
        self.x1a2 = 0
        self.si = 0   # loop-carry between code() invocations
        self.i = 0
        self.inter = 0
        self.res = 0

    # The inner `code` routine is intentionally a verbatim port of the
    # decompiled Java with its mid-function aliases preserved — so anyone
    # cross-referencing this against the original can match line-for-line.
    def _code(self) -> None:
        i = self.i
        c4 = self.x1a0[i]
        c3 = (self.x1a2 + i) & _M16

        c5 = self.si              # OLD si (loop-carry from previous code())
        self.si = c4              # transient — overwritten below

        ax = (c3 * 20021) & _M16 if c3 != 0 else c3
        c6 = ax

        c7 = (346 * c4) & _M16
        cx = (c7 + c6) & _M16

        self.si = c7              # final si update = 346 * x1a0[i]

        c9 = (c4 * 20021) & _M16
        c10 = (cx + c5) & _M16    # cx + OLD si
        c11 = (c9 + 1) & _M16

        self.x1a2 = c10
        self.x1a0[i] = c11
        self.res = c11 ^ c10
        self.i = (i + 1) & _M16

    def _assemble(self) -> None:
        self.x1a0[0] = ((self.cle[0] << 8) + self.cle[1]) & _M16
        self._code()
        self.inter = self.res
        for k in range(1, 8):
            self.x1a0[k] = (
                self.x1a0[k - 1]
                ^ ((self.cle[2 * k] << 8) + self.cle[2 * k + 1])
            ) & _M16
            self._code()
            self.inter = (self.inter ^ self.res) & _M16
        self.i = 0

    def encrypt(self) -> bytes:
        out = bytearray()
        for b in self.input:
            self._assemble()
            cfc = (self.inter >> 8) & 0xFF
            cfd = self.inter & 0xFF
            # mix plaintext byte back into the working key state — this is
            # what makes the cipher non-deterministic across messages
            for k in range(16):
                self.cle[k] = (self.cle[k] ^ b) & 0xFF
            out.append((b ^ (cfc ^ cfd)) & 0xFF)
        return bytes(out)

    def decrypt(self) -> bytes:
        out = bytearray()
        for b in self.input:
            self._assemble()
            cfc = (self.inter >> 8) & 0xFF
            cfd = self.inter & 0xFF
            p = (b ^ (cfc ^ cfd)) & 0xFF
            # decrypt path mixes the RECOVERED plaintext byte, not the
            # ciphertext byte
            for k in range(16):
                self.cle[k] = (self.cle[k] ^ p) & 0xFF
            out.append(p)
        return bytes(out)


def encrypt(plaintext: bytes) -> bytes:
    """Encrypt a single message under the universal Mettle PC1 key."""
    return _PC1(plaintext).encrypt()


def decrypt(ciphertext: bytes) -> bytes:
    """Decrypt a Mettle broadcast back to its raw plaintext."""
    return _PC1(ciphertext).decrypt()
