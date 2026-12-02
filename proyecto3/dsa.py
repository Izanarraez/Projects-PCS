# DSA: generación de claves y verificación de firmas
# Implementación académica. SHA-256 y firma se integran aparte.

import secrets
import hashlib  # Solo para las pruebas
import unittest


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


def es_primo(n, rondas=40):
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
    for i in range(rondas):
        # Elegir un número aleatorio entre 2 y n-2
        a = secrets.randbelow(n - 3) + 2
        # Usamos pow por eficiencia al buscar primos grandes
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for j in range(s - 1):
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

def generar_primo(bits):
    # Generar un número primo probable del tamaño indicado
    while True:
        numero = secrets.randbits(bits)
        numero = numero | (1 << (bits - 1))  # Primer bit a 1
        numero = numero | 1                 # Último bit a 1 (impar)
        if es_primo(numero):
            return numero


def generar_p_q(bits_p=2048):
    # Generar p y q de forma que q divida a p-1
    if bits_p not in (2048, 3072):
        raise ValueError("p debe tener 2048 o 3072 bits")
    q = generar_primo(256)
    while True:
        # p = multiplicador * q + 1
        multiplicador = secrets.randbits(bits_p - 256 + 1)
        multiplicador = multiplicador - multiplicador % 2
        p = multiplicador * q + 1
        if p.bit_length() == bits_p and es_primo(p):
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

def verificar_firma(mensaje, r, s, p, q, g, y, sha256):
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
    resumen = sha256(mensaje)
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


# =================================================================
# 4. PRUEBAS UNITARIAS
# =================================================================

# Vector de prueba RFC 6979, apéndice A.2.2, DSA 2048, SHA-256.
P = int('''9DB6FB5951B66BB6FE1E140F1D2CE5502374161FD6538DF1648218642F0B5C48
C8F7A41AADFA187324B87674FA1822B00F1ECF8136943D7C55757264E5A1A44F
FE012E9936E00C1D3E9310B01C7D179805D3058B2A9F4BB6F9716BFE6117C6B5
B3CC4D9BE341104AD4A80AD6C94E005F4B993E14F091EB51743BF33050C38DE2
35567E1B34C3D6A5C0CEAA1A0F368213C3D19843D0B4B09DCB9FC72D39C8DE41
F1BF14D4BB4563CA28371621CAD3324B6A2D392145BEBFAC748805236F5CA2FE
92B871CD8F9C36D3292B5509CA8CAA77A2ADFC7BFD77DDA6F71125A7456FEA15
3E433256A2261C6A06ED3693797E7995FAD5AABBCFBE3EDA2741E375404AE25B'''.replace('\n',''),16)
Q = int('F2C3119374CE76C9356990B465374A17F23F9ED35089BD969F61C6DDE9998C1F',16)
G = int('''5C7FF6B06F8F143FE8288433493E4769C4D988ACE5BE25A0E24809670716C613
D7B0CEE6932F8FAA7C44D2CB24523DA53FBE4F6EC3595892D1AA58C4328A06C4
6A15662E7EAA703A1DECF8BBB2D05DBE2EB956C142A338661D10461C0D135472
085057F3494309FFA73C611F78B32ADBB5740C361C9F35BE90997DB2014E2EF5
AA61782F52ABEB8BD6432C4DD097BC5423B285DAFB60DC364E8161F4A2A35ACA
3A10B1C4D203CC76A470A33AFDCBDD92959859ABD8B56E1725252D78EAC66E71
BA9AE3F1DD2487199874393CD4D832186800654760E1E34C09E4D155179F9EC0
DC4473F996BDCE6EED1CABED8B6F116F7AD9CF505DF0F998E34AB27514B0FFE7'''.replace('\n',''),16)
Y = int('''667098C654426C78D7F8201EAC6C203EF030D43605032C2F1FA937E5237DBD94
9F34A0A2564FE126DC8B715C5141802CE0979C8246463C40E6B6BDAA2513FA61
1728716C2E4FD53BC95B89E69949D96512E873B9C8F8DFD499CC312882561ADE
CB31F658E934C0C197F2C4D96B05CBAD67381E7B768891E4DA3843D24D94CDFB
5126E9B8BF21E8358EE0E0A30EF13FD6A664C0DCE3731F7FB49A4845A4FD8254
687972A2D382599C9BAC4E0ED7998193078913032558134976410B89D2C171D1
23AC35FD977219597AA7D15C1A9A428E59194F75C721EBCBCFAE44696A499AFA
74E04299F132026601638CB87AB79190D4A0986315DA8EEC6561C938996BEADF'''.replace('\n',''),16)
R = int('EACE8BDBBE353C432A795D9EC556C6D021F7A03F42C36E9BC87E4AC7932CC809',16)
S = int('7081E175455F9247B812B74583E9E94F9EA79BD640DC962533B0680793A38D53',16)


def hash_de_prueba(mensaje):
    # hashlib se usa SOLO en las pruebas, hasta integrar el SHA del compañero.
    return hashlib.sha256(mensaje).digest()


class PruebasDSA(unittest.TestCase):
    def test_potencia(self):
        self.assertEqual(potencia_modular(5, 3, 7), 6)

    def test_inverso(self):
        self.assertEqual(inverso_modular(3, 11), 4)
        with self.assertRaises(ValueError):
            inverso_modular(2, 4)

    def test_primalidad(self):
        self.assertTrue(es_primo(101))
        self.assertFalse(es_primo(91))
        self.assertFalse(es_primo(1763))

    def test_generacion_claves(self):
        p, q = generar_p_q()
        g = calcular_g(p, q)
        x, y = generar_claves(p, q, g)
        self.assertEqual(p.bit_length(), 2048)
        self.assertEqual(q.bit_length(), 256)
        self.assertTrue(es_primo(p))
        self.assertTrue(es_primo(q))
        self.assertEqual((p - 1) % q, 0)
        self.assertTrue(1 < g < p)
        self.assertEqual(pow(g, q, p), 1)
        self.assertTrue(1 <= x < q)
        self.assertEqual(y, pow(g, x, p))

    def test_firma_valida(self):
        self.assertTrue(verificar_firma(b'sample', R, S, P, Q, G, Y, hash_de_prueba))

    def test_mensaje_alterado(self):
        # s (0x73) -> r (0x72): cambia un único bit.
        self.assertFalse(verificar_firma(b'rample', R, S, P, Q, G, Y, hash_de_prueba))

    def test_r_alterado(self):
        self.assertFalse(verificar_firma(b'sample', R ^ 1, S, P, Q, G, Y, hash_de_prueba))

    def test_s_alterado(self):
        self.assertFalse(verificar_firma(b'sample', R, S ^ 1, P, Q, G, Y, hash_de_prueba))

    def test_rango_invalido(self):
        self.assertFalse(verificar_firma(b'sample', 0, S, P, Q, G, Y, hash_de_prueba))
        self.assertFalse(verificar_firma(b'sample', R, Q, P, Q, G, Y, hash_de_prueba))


if __name__ == '__main__':
    unittest.main(verbosity=2)
