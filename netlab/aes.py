"""AES-128 in CFB mode for SNMPv3 privacy (RFC 3826). Pure Python so no packages are needed.
Not hardened against timing attacks; used only to talk to your own devices."""

def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

def _make_sbox():
    exp, log, x = [0] * 255, [0] * 256, 1
    for i in range(255):
        exp[i], log[x] = x, i
        x ^= _xtime(x)
    box = []
    for a in range(256):
        inv = exp[(255 - log[a]) % 255] if a else 0
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        box.append(s ^ 0x63)
    return box

SBOX = _make_sbox()

def expand_key(key):
    words, rcon = [list(key[i:i + 4]) for i in range(0, 16, 4)], 1
    for i in range(4, 44):
        t = words[i - 1][:]
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], t)])
    return [sum(words[i:i + 4], []) for i in range(0, 44, 4)]

def encrypt_block(block, round_keys):
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # shift rows (column-major state)
        if rnd < 10:
            mixed = []
            for c in range(0, 16, 4):
                col = s[c:c + 4]
                all_ = col[0] ^ col[1] ^ col[2] ^ col[3]
                mixed += [col[i] ^ all_ ^ _xtime(col[i] ^ col[(i + 1) % 4]) for i in range(4)]
            s = mixed
        s = [b ^ k for b, k in zip(s, round_keys[rnd])]
    return bytes(s)

def cfb(key, iv, data, decrypt=False):
    round_keys, register, out = expand_key(key), iv, b""
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        result = bytes(a ^ b for a, b in zip(block, encrypt_block(register, round_keys)))
        register = block if decrypt else result
        out += result
    return out
