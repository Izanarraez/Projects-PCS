from bitarray import bitarray
from bitarray.util import ba2int, int2ba

H_INICIAL = [
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]

K_RONDAS = [
    0x428A2F98,
    0x71374491,
    0xB5C0FBCF,
    0xE9B5DBA5,
    0x3956C25B,
    0x59F111F1,
    0x923F82A4,
    0xAB1C5ED5,
    0xD807AA98,
    0x12835B01,
    0x243185BE,
    0x550C7DC3,
    0x72BE5D74,
    0x80DEB1FE,
    0x9BDC06A7,
    0xC19BF174,
    0xE49B69C1,
    0xEFBE4786,
    0x0FC19DC6,
    0x240CA1CC,
    0x2DE92C6F,
    0x4A7484AA,
    0x5CB0A9DC,
    0x76F988DA,
    0x983E5152,
    0xA831C66D,
    0xB00327C8,
    0xBF597FC7,
    0xC6E00BF3,
    0xD5A79147,
    0x06CA6351,
    0x14292967,
    0x27B70A85,
    0x2E1B2138,
    0x4D2C6DFC,
    0x53380D13,
    0x650A7354,
    0x766A0ABB,
    0x81C2C92E,
    0x92722C85,
    0xA2BFE8A1,
    0xA81A664B,
    0xC24B8B70,
    0xC76C51A3,
    0xD192E819,
    0xD6990624,
    0xF40E3585,
    0x106AA070,
    0x19A4C116,
    0x1E376C08,
    0x2748774C,
    0x34B0BCB5,
    0x391C0CB3,
    0x4ED8AA4A,
    0x5B9CCA4F,
    0x682E6FF3,
    0x748F82EE,
    0x78A5636F,
    0x84C87814,
    0x8CC70208,
    0x90BEFFFA,
    0xA4506CEB,
    0xBEF9A3F7,
    0xC67178F2,
]

def desp_cir(x,n):
    #Como python no tiene limete de memoria matematica esto hace es recortar lo que pase de 32 bits (0xFFFFFFFF)
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

def padding_sha(m):

    bits = m.copy()
    l_bits = len(bits)

    bits.append(1)
    bits.extend([0] * ((448 - len(bits)) % 512)) #ceros necesarios
    bits.extend(int2ba(l_bits, length=64, endian='big'))

    return bits

def sha_256(m):

    if len(m) >= (1 << 64):
       raise ValueError("El mensaje supera la longitud maxima de 2^64 - 1 bits")
    
    datos = padding_sha(m)
    H = H_INICIAL.copy()

    for ini in range(0, len(datos), 512):
        blq = datos[ini : ini + 512]
        W = [ba2int(blq[i : i +32]) for i in range(0, 512, 32)]

        for t in range(16, 64):
            s0 = desp_cir(W[t - 15], 7) ^ desp_cir(W[t - 15], 18) ^ (W[t - 15] >> 3)
            s1 = desp_cir(W[t - 2], 17) ^ desp_cir(W[t - 2], 19) ^ (W[t - 2] >> 10)
            W.append((W[t - 16] + s0 + W[t - 7] + s1) & 0xFFFFFFFF)

        a, b, c, d, e, f, g, h = H

        for t in range(64):
            S1 = desp_cir(e, 6) ^ desp_cir(e, 11) ^ desp_cir(e, 25)
            ch = (e & f) ^ ((~e) & g)
            tmp1 = (h + S1 + ch + K_RONDAS[t] + W[t]) & 0xFFFFFFFF

            S0 = desp_cir(a, 2) ^ desp_cir(a, 13) ^ desp_cir(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            tmp2 = (S0 + maj) & 0xFFFFFFFF

            h = g
            g = f
            f = e
            e = (d + tmp1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (tmp1 + tmp2) & 0xFFFFFFFF

        H[0] = (H[0] + a) & 0xFFFFFFFF
        H[1] = (H[1] + b) & 0xFFFFFFFF
        H[2] = (H[2] + c) & 0xFFFFFFFF
        H[3] = (H[3] + d) & 0xFFFFFFFF
        H[4] = (H[4] + e) & 0xFFFFFFFF
        H[5] = (H[5] + f) & 0xFFFFFFFF
        H[6] = (H[6] + g) & 0xFFFFFFFF
        H[7] = (H[7] + h) & 0xFFFFFFFF

    resul = bitarray(endian='big')

    for palab in H:
        resul.extend(int2ba(palab, length=32, endian='big'))

    return resul

def hmac(K,m):

    if(len(K) > 512):
        K = sha_256(K)
    if(len(K) < 512):
        K = K + bitarray('0' * (512 - len(K)), endian='big')

    ipad = bitarray('00110110' * 64, endian='big')
    opad = bitarray('01011100' * 64, endian='big')

    return sha_256((K ^ opad) + sha_256((K ^ ipad)+m))

def derivar_K(q,x,h1):

    N = q.bit_length()
    n_bytes = (N + 7) // 8
    n_bits = n_bytes * 8

    V = bitarray('00000001' * n_bytes, endian='big')
    K = bitarray('00000000' * n_bytes, endian='big')

    sep0 = bitarray('00000000',endian='big')
    sep1 = bitarray('00000001',endian='big')

    x_bits = int2ba(x,length=n_bits, endian='big')
    z_int = ba2int(h1[:N])
    z_bits = int2ba(z_int % q, length=n_bits, endian='big')

    K = hmac(K, V + sep0 + x_bits + z_bits)
    V = hmac(K, V)
    K = hmac(K, V + sep1 + x_bits + z_bits)
    V = hmac(K, V)

    while True:
        V = hmac(K, V)
        k = ba2int(V[:N])

        if(1 <= k < q):
            yield k

        K = hmac(K, V + sep0)
        V = hmac(K, V)

def firma(m, p,q,g, x):

    if not(1 <= x < q):
        raise ValueError("Clave privada x fuera de rango [1, q-1]")

    N = q.bit_length()
    h1 = sha_256(bytes_a_bitarray(m))
    z = ba2int(h1[:N])

    for k in derivar_K(q, x, h1):
        r = pow(g, k, p) % q
        if r == 0:
            continue

        K_inv = pow(k, -1, q)
        s = (K_inv * (z + x * r)) % q

        if s != 0:
            return (r,s)

def sha256_bytes(m):
    return sha_256(bytes_a_bitarray(m)).tobytes()

def bytes_a_bitarray(datos):

    if isinstance(datos,bitarray):
        return datos.copy()

    bitarr = bitarray(endian='big')
    bitarr.frombytes(datos)

    return bitarr
