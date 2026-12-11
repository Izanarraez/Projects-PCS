# DSA: generación de claves y verificación de firmas
# Implementación académica. SHA-256 y firma se integran aparte.

import secrets
import firma as fm


# =================================================================
# 1. ARITMÉTICA MODULAR
# =================================================================

def potencia_modular(base, exponente, modulo):
    # Calcula (base ** exponente) % modulo de forma rápida
    resultado = 1
    base = base % modulo
    while exponente > 0:
        if exponente % 2 == 1:
            resultado = (resultado * base) % modulo
        base = (base * base) % modulo
        exponente = exponente // 2
    return resultado


def inverso_modular(numero, modulo):
    # Algoritmo de Euclides extendido
    r_anterior = modulo
    r = numero % modulo
    t_anterior = 0
    t = 1
    while r != 0:
        cociente = r_anterior // r
        r_anterior, r = r, r_anterior - cociente * r
        t_anterior, t = t, t_anterior - cociente * t
    # Comprobar si existe el inverso
    if r_anterior != 1:
        raise ValueError("No existe inverso modular")
    return t_anterior % modulo


def es_primo(n, rondas=56):
    # Test de primalidad Miller-Rabin
    if n < 2:
        return False
    # Descartar múltiplos de primos pequeños
    for primo in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == primo:
            return True
        if n % primo == 0:
            return False
    # Descomponer n - 1 = 2^s * d
    d = n - 1
    s = 0
    while d % 2 == 0:
        d = d // 2
        s += 1
    for _ in range(rondas):
        # Elegir un número aleatorio entre 2 y n-2
        a = secrets.randbelow(n - 3) + 2
        # Usamos pow por eficiencia al buscar primos grandes
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        if x != n - 1:
            return False
    # El número es probablemente primo
    return True


# =================================================================
# 2. GENERACIÓN DE PARÁMETROS Y CLAVES
# =================================================================

def generar_primo(bits, rondas=56):
    # Generar un número primo probable del tamaño indicado
    while True:
        numero = secrets.randbits(bits)
        numero = numero | (1 << (bits - 1))  # Primer bit a 1
        numero = numero | 1                 # Último bit a 1 (impar)
        if es_primo(numero,rondas=rondas):
            return numero


def generar_p_q(bits_p=2048):
    # Generar p y q de forma que q divida a p-1
    if bits_p not in (2048, 3072):
        raise ValueError("p debe tener 2048 o 3072 bits")
    
    rondas = 56 if bits_p == 2048 else 64

    q = generar_primo(256, rondas=rondas)
    while True:
        # p = multiplicador * q + 1
        multiplicador = secrets.randbits(bits_p - 256 + 1)
        multiplicador = multiplicador - multiplicador % 2
        p = multiplicador * q + 1
        if p.bit_length() == bits_p and es_primo(p, rondas=rondas):
            return p, q


def calcular_g(p, q):
    # g = h^((p-1)/q) mod p
    exponente = (p - 1) // q
    h = 2
    while h < p - 1:
        g = potencia_modular(h, exponente, p)
        if g > 1:
            return g
        h += 1
    raise ValueError("No se encontró un generador")


def generar_claves(p, q, g):
    # Clave privada: número aleatorio entre 1 y q-1
    x = secrets.randbelow(q - 1) + 1
    # Clave pública: y = g^x mod p
    y = potencia_modular(g, x, p)
    return x, y


# =================================================================
# 3. VERIFICACIÓN DE FIRMA
# =================================================================

def verificar_firma(mensaje, r, s, p, q, g, y):
    """Recibe parámetros públicos válidos y una función SHA-256.
    La función SHA-256 recibe bytes y devuelve 32 bytes.
    """
    # 1. Comprobar los rangos de la firma
    if not (0 < r < q and 0 < s < q):
        return False
    # Comprobar que la clave pública pertenece al subgrupo
    if not (1 < y < p) or potencia_modular(y, q, p) != 1:
        return False
    # 2. Calcular el hash y convertirlo en entero
    resumen = fm.sha256_bytes(mensaje)
    if not isinstance(resumen, bytes) or len(resumen) != 32:
        raise ValueError("SHA-256 debe devolver 32 bytes")
    z = int.from_bytes(resumen, "big")
    # Con q de 256 bits no hay que recortar el hash.
    if q.bit_length() < 256:
        z = z >> (256 - q.bit_length())
    # 3. Calcular el inverso de s módulo q
    w = inverso_modular(s, q)
    # 4. Calcular los dos exponentes
    u1 = (z * w) % q
    u2 = (r * w) % q
    # 5. Calcular v usando la clave pública
    valor1 = potencia_modular(g, u1, p)
    valor2 = potencia_modular(y, u2, p)
    v = ((valor1 * valor2) % p) % q
    # 6. Comparar v con r
    return v == r
