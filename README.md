# WarpCrypto

> Fast Cryptography Extension Library — Rust Implementation

WarpCrypto is a high-performance cryptography library written in **Rust** as a Python extension (via [PyO3](https://pyo3.rs) + [maturin](https://maturin.rs)).
It implements the cryptographic algorithms required by Telegram's MTProto protocol:

- **`AES-256-IGE`** — used in [MTProto v2.0](https://core.telegram.org/mtproto)
- **`AES-256-CTR`** — used for [CDN encrypted files](https://core.telegram.org/cdn)
- **`kdf`** — key derivation function per MTProto 2.0 spec
- **`pack_message` / `unpack_message`** — combined KDF+AES-IGE in a single call (1 GIL release vs 3 for tgcrypto)

It is also a plain Rust crate, without Python:

```toml
[dependencies]
warpcrypto = "2"
```

```rust
let packed = warpcrypto::pack_message(&auth_key, &auth_key_id, &session_id, salt, msg_id, seq_no, &body);
let msg = warpcrypto::unpack_message(&reply, &auth_key, &auth_key_id, &session_id, true)?;

warpcrypto::ige256_encrypt(&mut data, &key, &iv)?;        // data.len() must be a multiple of 16
warpcrypto::ctr256(&mut data, &key, &mut iv, &mut state); // encrypt and decrypt are the same

let mut stream = warpcrypto::Ctr256::new(&key, &iv);       // same as ctr256, key expanded once
stream.apply_keystream(&mut data[..100]);
stream.apply_keystream(&mut data[100..]);

let (aes_key, aes_iv) = warpcrypto::kdf(&auth_key, &msg_key, true);

// for a packet already in a buffer; the caller checks the rest of the plaintext
let msg_key = warpcrypto::encrypt_in_place(&mut packet[24..], &auth_key, true)?;
warpcrypto::decrypt_in_place(&mut reply[24..], &auth_key, &msg_key, false)?;
```

AES and SHA-256 use the CPU's own instructions when they are there (AES-NI, SHA or AVX2 on x86, the ARMv8 Cryptography Extensions on ARM), picked at runtime; no build flags needed.

## Features

- **3–5× faster** than tgcrypto (C extension) in multi-client benchmarks
- **Hardware AES** (AES-NI on x86, ARMv8 AES on ARM) via the `aes` crate's runtime CPU feature detection (`cpufeatures`)
- **Zero-copy** IGE with block-aligned operations
- **Block-based CTR** — processes 16-byte blocks with `chunks_exact_mut`, not byte-by-byte
- **Proper state propagation** — IV and state bytearrays are mutated in-place matching tgcrypto exactly
- **Memory safe** — safe Rust except the x86 CPU instructions in `src/x86.rs` and small `unsafe` blocks that zero keys; those outside that file are checked with Miri in CI
- **Zero compiler warnings**

## Requirements

- Python 3.8 or higher
- Rust toolchain (for building from source; pre-built wheels available for most platforms)

## Installation

```bash
pip install WarpCrypto
```

Install from source:

```bash
pip install maturin
maturin build --release
pip install target/wheels/*.whl
```

## API

```python
def ige256_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes: ...
def ige256_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes: ...

def ctr256_encrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes: ...
def ctr256_decrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes: ...

def kdf(auth_key: bytes, msg_key: bytes, outgoing: bool) -> tuple[bytes, bytes]: ...

def pack_message(data: bytes, salt: int, session_id: bytes, auth_key: bytes, auth_key_id: bytes) -> bytes: ...
def unpack_message(packed: bytes, session_id: bytes, auth_key: bytes, auth_key_id: bytes) -> bytes: ...
```

## Usage

### IGE Mode (MTProto 2.0)

```python
import os
import warpcrypto

data = os.urandom(10 * 1024 * 1024)
key = os.urandom(32)
iv = os.urandom(32)

ige_encrypted = warpcrypto.ige256_encrypt(data, key, iv)
ige_decrypted = warpcrypto.ige256_decrypt(ige_encrypted, key, iv)
assert data == ige_decrypted
```

### CTR Mode (CDN)

```python
import os
import warpcrypto

data = os.urandom(10 * 1024 * 1024)
key = os.urandom(32)
enc_iv = bytearray(os.urandom(16))
dec_iv = bytearray(enc_iv)

ctr_encrypted = warpcrypto.ctr256_encrypt(data, key, enc_iv, bytearray(1))
ctr_decrypted = warpcrypto.ctr256_decrypt(ctr_encrypted, key, dec_iv, bytearray(1))
assert data == ctr_decrypted
```

### KDF (MTProto 2.0 key derivation)

```python
import warpcrypto

auth_key = bytes(range(256))
msg_key = os.urandom(16)

aes_key, aes_iv = warpcrypto.kdf(auth_key, msg_key, outgoing=True)   # x=0
aes_key, aes_iv = warpcrypto.kdf(auth_key, msg_key, outgoing=False)  # x=8
```

## Testing

```bash
pip install pytest
pytest
```

## Performance

WarpCrypto outperforms tgcrypto (C extension) by **3–5×** across all client counts (1–128 concurrent clients).
Performance scales with AES-NI availability (most x86_64 and Apple Silicon CPUs).

## License

[Apache-2.0](LICENSE). Forks and copies must keep the [NOTICE](NOTICE) file with credit to WarpCrypto and Riajul. Originally based on TgCrypto by Dan.
