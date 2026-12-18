---
title: "C5 Portable Canonical JSON Encoding Specification (vbag-cap-json/2)"
version: "vbag-cap-json/2"
mode: "portable-canonical/2"
hash_domain: "vbag-cap/1"
date: 2026-11-17
status: normative
---

# `vbag-cap-json/2` — Normative Canonical JSON Specification

This document specifies `vbag-cap-json/2`, the portable, language- and toolchain-independent canonical JSON byte encoding used by replay mode `portable-canonical/2` under hash domain `vbag-cap/1`:

```
digest = lowercase_hex(SHA256("vbag-cap/1" || capability || caller || vbag_cap_json_v2(value)))
```

`vbag-cap-json/2` replaces the under-specified `vbag-cap-json/1` / `portable-canonical/1` profile. Live runtime journaling (`legacy-serde/1`) remains byte-for-byte unchanged and is marked **non-portable**.

## 1. Input Acceptance & Structural Rules

1. **UTF-8 and RFC 8259 JSON.** Input bytes MUST be valid UTF-8 forming a single RFC 8259 JSON value (optional surrounding RFC 8259 whitespace `0x20`, `0x09`, `0x0A`, `0x0D` is permitted on raw text input).
2. **Nesting Depth Limit.** Maximum container nesting depth (arrays `[` and objects `{`) is **128** levels. Deeper inputs MUST be rejected before parsing/encoding.
3. **Duplicate Object Keys.** Every JSON object MUST have unique member names after JSON string unescaping (including `\uXXXX` and UTF-16 surrogate pairs). Duplicate keys anywhere in the value MUST be rejected.
4. **Object Member Ordering.** Object members are sorted lexicographically in ascending order of the raw **UTF-8 byte sequence** of the unescaped member name.
5. **Compact Punctuation.** No whitespace is emitted between tokens. Object members are separated by `,` (`0x2C`) and keys from values by `:` (`0x3A`). Array elements retain source order and are separated by `,` (`0x2C`).
6. **Literals.** `null`, `true`, and `false` are emitted verbatim as lowercase ASCII.
7. **Strings.** Strings are enclosed in `"` (`0x22`). Every Unicode scalar value `c` in the unescaped string is encoded as:
   - `"` (`U+0022`) → `\"`
   - `\` (`U+005C`) → `\\`
   - `U+0008` → `\b`
   - `U+000C` → `\f`
   - `U+000A` → `\n`
   - `U+000D` → `\r`
   - `U+0009` → `\t`
   - Any other control character `U+0000..=U+001F` → lowercase 6-byte `\u00xx` (hex digits `0-9`, `a-f`)
   - All other scalar values (`>= U+0020`, including `/` `U+002F`) → raw UTF-8 bytes without escaping.
8. **Output Encoding.** Canonical output bytes are UTF-8 with no BOM and no trailing newline.

## 2. Numeric Grammar & Profile Limits

Input numbers MUST conform strictly to the RFC 8259 `number` grammar:

```abnf
number = [ "-" ] int [ frac ] [ exp ]
int    = "0" / ( DIGIT1-9 *DIGIT )
frac   = "." 1*DIGIT
exp    = ("e" / "E") [ "+" / "-" ] 1*DIGIT
```

Any token outside this grammar (e.g., `NaN`, `Infinity`, `-Infinity`, leading `+`, leading zeros such as `01`, `.5`, `1.`, hexadecimal literals) MUST be rejected.

`e_raw` is accumulated with checked 64-bit arithmetic; an exponent whose magnitude cannot be represented as `i64` MUST be rejected explicitly. Exponent magnitudes MUST NOT be clamped. Overflow and underflow classification MUST give the same result as using the exact $p = e_{\text{raw}} - |\text{frac\_digits}|$, including when large exponents are cancelled by fraction digits.

### 2.1 Integer Tokens (`frac` absent and `exp` absent)

1. **Signed-zero integer rejection.** The token `-0` (minus sign with zero and neither `frac` nor `exp`) is **rejected** by `vbag-cap-json/2`. Signed zero MUST be written in floating-point syntax (e.g. `-0.0`).
2. **Representation range.** Integer tokens MUST represent an exact mathematical integer in the union of signed and unsigned 64-bit two's-complement ranges:
   $$[-2^{63},\ 2^{64} - 1] = [-9223372036854775808,\ 18446744073709551615]$$
   Integer tokens outside this range (such as `18446744073709551616` or `-9223372036854775809`) MUST be **rejected** (never silently rounded to floating-point).
   Note: integers in $(2^{53}, 2^{64} - 1]$ (such as `9007199254740993`) are preserved **exact** without binary64 precision loss.
3. **Canonical integer output.** Emit `0` for zero; otherwise emit optional `-` (if negative) followed by minimal base-10 ASCII digits with no leading zeros, no `.`, and no `e`.

### 2.2 Floating-Point Tokens (`frac` present or `exp` present)

#### A. Decoding (JSON token → IEEE-754 binary64)

Let the token encode sign $s \in \{0, 1\}$ (`1` if leading `-` is present, else `0`), exact non-negative integer significand $M \in \mathbb{Z}_{\ge 0}$ formed by concatenating the digits of `int` and `frac`, and decimal exponent $p = e_{\text{raw}} - |\text{frac\_digits}|$ (with $e_{\text{raw}} = 0$ if `exp` is absent). The exact rational value is $q = (-1)^s \cdot M \cdot 10^p$.

1. **Zero significand ($M = 0$).** Maps to IEEE-754 binary64 `+0.0` (bits `0x0000000000000000`) if $s = 0$, or `-0.0` (bits `0x8000000000000000`) if $s = 1$.
2. **Overflow rejection.** Let $T_{\max} = (2^{54} - 1) \cdot 2^{970}$ (equivalently $(2 - 2^{-53}) \cdot 2^{1023}$), the exact midpoint between the largest finite binary64 value $(2 - 2^{-52}) \cdot 2^{1023}$ and $2^{1024}$. If $M \cdot 10^p \ge T_{\max}$, the token overflows binary64 and MUST be **rejected**.
3. **Underflow.** If $M \cdot 10^p < 2^{-1075}$ (or equals $2^{-1075}$, where ties-to-even rounds to zero), the value rounds to binary64 `+0.0` (if $s = 0$) or `-0.0` (if $s = 1$).
4. **Rounding.** Every remaining positive rational $M \cdot 10^p$ is rounded to the nearest finite IEEE-754 binary64 value using **round-to-nearest, ties-to-even** on the binary64 significand (handling both normal values $2^{-1022} \le |v| \le \text{MAX}$ and subnormals $2^{-1074} \le |v| < 2^{-1022}$ exactly, with no intermediate double-rounding).

#### B. Encoding (IEEE-754 binary64 → canonical UTF-8 bytes)

Non-finite binary64 values (`NaN`, `+Infinity`, `-Infinity`) are invalid and MUST be rejected.

1. **Signed zero.**
   - Binary64 `+0.0` (`0x0000000000000000`) → `0.0`
   - Binary64 `-0.0` (`0x8000000000000000`) → `-0.0`
2. **Shortest round-trip decimal significand (Burger-Dybvig / Dragon4).**
   For a finite non-zero binary64 $v = (-1)^s \cdot m \cdot 2^e$ (where for normal numbers with biased exponent $b \in [1, 2046]$, $m = 2^{52} + \text{frac}$ and $e = b - 1075$; for subnormals with $b = 0$, $m = \text{frac} \in [1, 2^{52}-1]$ and $e = -1074$):
   - Upper midpoint: $v^+ = (2m + 1) \cdot 2^{e - 1}$.
   - Lower midpoint:
     - $v^- = (4m - 1) \cdot 2^{e - 2}$ if $b > 1$ and $m = 2^{52}$ (normal power-of-two boundary),
     - $v^- = (2m - 1) \cdot 2^{e - 1}$ otherwise.
   - Acceptance interval $I(v)$: closed $[v^-, v^+]$ if $m$ is even, open $(v^-, v^+)$ if $m$ is odd.
   - Choose the unique decimal integer $D$ of minimal digit length $n \ge 1$ ($10^{n-1} \le D < 10^n$, no trailing zero digits unless $n = 1$) and decimal exponent $k \in \mathbb{Z}$ such that $d = D \cdot 10^{k - n} \in I(v)$.
   - If two candidates $d_1, d_2$ of the same minimal length $n$ satisfy $I(v)$, choose the one minimizing $|d_i - |v||$.
   - If $|d_1 - |v|| = |d_2 - |v||$ (exact midpoint tie), choose the candidate whose last decimal digit ($D \bmod 10$) is **even**.
3. **Exponent thresholds and formatting.**
   Let $p = k - 1$ (so $|d| = d_1.d_2\dots d_n \times 10^p$) and let `ds` be the $n$ ASCII digits of $D$. Emit `-` first if $s = 1$, followed by:
   - **Fixed-point notation** when $-4 \le p \le 15$:
     - If $p \ge n - 1$ (integral-valued float in fixed range): emit `ds`, followed by `p - (n - 1)` `'0'` bytes, followed by `.0`.
       Examples: `1.0` → `1.0`, `1e5` → `100000.0`, `1e15` → `1000000000000000.0`.
     - If $0 \le p < n - 1$: emit `ds[0..p+1]`, `.`, `ds[p+1..n]`.
       Example: `51.248178375505404` (`0x40499fc44f1b2f60`) → `51.248178375505404`.
     - If $-4 \le p < 0$: emit `0.`, followed by `(-p - 1)` `'0'` bytes, followed by `ds`.
       Examples: `0.5` → `0.5`, `1e-4` → `0.0001`.
   - **Scientific notation** when $p < -4$ or $p > 15$:
     - Significand: `ds` if $n = 1$; otherwise `ds[0]`, `.`, `ds[1..n]`.
     - Exponent: lowercase `e`, `-` if $p < 0$ (no `+` when $p > 0$), and minimal base-10 digits of $|p|$ with no leading zeros.
       Examples: `1e-5` → `1e-5`, `1e+05` → `100000.0`, `1.0E-005` → `1e-5`, `1e16` → `1e16`, `2^-1074` (`0x0000000000000001`) → `5e-324`.

## 3. Event Metadata & Fail-Closed Version Policy

- New portable replay events MUST carry `"canonicalization": "portable-canonical/2"` (and may carry `"hash_version": "vbag-cap/1"` and optionally `"canonical_encoding": "vbag-cap-json/2"`).
- Any explicit `"canonicalization"` other than `"legacy-serde/1"` or `"portable-canonical/2"` (including `"portable-canonical/1"` or `"vbag-cap-json/1"`), any `"hash_version"` other than `"vbag-cap/1"`, `"legacy-serde/1"`, or `"portable-canonical/2"`, or any `"canonical_encoding"` mismatching the declared mode MUST fail closed with `UnsupportedVersion` or `ModeMismatch`.
- Unversioned records (no `"canonicalization"` / `"hash_version"` label) are treated strictly as `legacy-serde/1` and marked **non-portable** (`portable_conformance: false`), per the binding F6 adjudication.
