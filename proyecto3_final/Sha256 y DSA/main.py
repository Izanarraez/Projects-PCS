from bitarray import bitarray
import os
import dsa as dsa
import firma as fm

def leer_fichero(fich):
    if not os.path.isfile(fich):
        raise FileNotFoundError("No se encuentra el fichero")

    with open(fich, 'rb') as f:
        return f.read()

def guardar_en_txt(fich, datos):
    with open(fich, 'w', encoding='utf-8') as f:
        for clave, valor in datos.items():
            f.write(f"{clave} = {valor}\n")

def cargar_txt(fich):
    if not os.path.isfile(fich):
            raise FileNotFoundError("No se encuentra el fichero")
    datos = {}
    with open(fich, 'r', encoding='utf-8') as f:
            for linea in f:
                linea = linea.strip()

                if not linea:
                    continue
                if "=" not in linea:
                    raise ValueError(f"Formato invalido")

                clave, valor = linea.split("=", 1)
                datos[clave.strip()] = valor.strip()

    return datos

def leer_fichero_bitarray(fich):
    if not os.path.isfile(fich):
        raise FileNotFoundError("No se encuentra el fichero")

    bits = bitarray(endian='big')
    with open(fich, 'rb') as f:
        bits.fromfile(f)

    return bits

def texto_a_bitarray(texto):

    bits = bitarray(endian='big')
    bits.frombytes(texto.encode('utf-8'))

    return bits

def verificacion_integridad_y_clave(m, r, s, p, q, g, y):
    if not (0 < r < q and 0 < s < q):
        return False, "Invalida (Valores (r, s) fuera de rango)"

    if not (1 < y < p) or dsa.potencia_modular(y, q, p) != 1:
        return False, "Invalida (La clave publica ha sido alterada)"

    if dsa.verificar_firma(m, r, s, p, q, g, y):
        return True, "Valida (Mensaje integro y clave valida)"
    else:
        return False, "Invalida (Mensaje manipulado o no corresponde la clave)" 


def generar_claves():
     
    t_bits = input("Introduce tamaño de p (2048 o 3072):").strip()
    bits_p = int(t_bits) if t_bits else 2048

    p, q = dsa.generar_p_q(bits_p)
    g = dsa.calcular_g(p, q)
    x, y = dsa.generar_claves(p, q, g)

    clave_publica = input("Nombre de fichero donde se guarda la clave publica ej publica.txt:").strip() or "publica.txt"
    clave_privada = input("Nombre de fichero donde se guarda la clave privada ej privada.txt:").strip() or "privada.txt"

    guardar_en_txt(clave_publica,{"L":bits_p,"N":256,"p":hex(p),"q":hex(q),"g":hex(g),"y":hex(y)})
    guardar_en_txt(clave_privada,{"p":hex(p),"q":hex(q),"g":hex(g),"x":hex(x),"y":hex(y)})

    print(f"Claves guardadas {clave_publica} y {clave_privada} ")

def firmar_texto():
    clave_privada = input("Nombre del fichero de clave privada:").strip() or "privada.txt"
    claves = cargar_txt(clave_privada)

    m = input("Escribe un mensaje para firmar:")
    m_bytes = m.encode('utf-8')

    p = int(claves["p"], 16)
    q = int(claves["q"], 16)
    g = int(claves["g"], 16)
    x = int(claves["x"], 16)
    y = int(claves["y"], 16)

    r, s = fm.firma(m_bytes, p, q, g, x)
    print(f"Firma generada")
    print(f"r = {hex(r)}\ns = {hex(s)}")

    _, ver = verificacion_integridad_y_clave(m_bytes, r, s, p, q, g, y)
    print(f"Verificacion: {ver}")

def firmar_fichero():
    fich_en = input("Introducce el nombre del fichero a firmar:").strip() or "texto.txt"
    clave_privada = input("Introduce el nombre del fichero con clave privada:").strip() or "privada.txt"
    fich_fir = input("Introduce el nombre del fichero firmado:").strip() or "firma.txt"

    m_bytes = leer_fichero(fich_en)
    claves = cargar_txt(clave_privada)

    p = int(claves["p"], 16)
    q = int(claves["q"], 16)
    g = int(claves["g"], 16)
    x = int(claves["x"], 16)

    sha = fm.sha256_bytes(m_bytes).hex()
    r, s = fm.firma(m_bytes,p,q,g,x)

    guardar_en_txt(fich_fir,{"Ruta de fichero":fich_en,"sha256":sha,"r":hex(r),"s":hex(s)})

    print(f"Fichero {fich_en} ha sido firmado")
    print(f"sha-256: {sha}")
    print(f"Ha sido guardado en {fich_fir}")

def verificar_firma_fichero():

    fich_origin = input("Introducce el nombre del fichero a verificar:").strip() or "texto.txt"
    clave_publica = input("Introduce el nombre del fichero con clave publica:").strip() or "publica.txt"
    fich_fir = input("Introduce el nombre del fichero con la firma:").strip() or "firma.txt"

    m_origin = leer_fichero(fich_origin)
    clave = cargar_txt(clave_publica)
    firma = cargar_txt(fich_fir)

    p = int(clave["p"], 16)
    q = int(clave["q"], 16)
    g = int(clave["g"], 16)
    y = int(clave["y"], 16)
    r = int(firma["r"], 16)
    s = int(firma["s"], 16)

    _, ver = verificacion_integridad_y_clave(m_origin, r, s, p, q, g, y)
    print(f"Verificacion: {ver}")

def pruebas_manipulacion():

    fich_en = input("Introducce el nombre del fichero original:").strip() or "texto.txt"
    clave_publica = input("Introduce el nombre del fichero con clave publica:").strip() or "publica.txt"
    fich_fir = input("Introduce el nombre del fichero firmado:").strip() or "firma.txt"
    clave_publica2 = input("Introduce el nombre del fichero con clave publica del usuario 2:").strip() or "publica2.txt"
    clave_privada2 = input("Introduce el nombre del fichero con clave privada del usuario 2:").strip() or "privada2.txt"

    m_origin = leer_fichero_bitarray(fich_en)
    clave = cargar_txt(clave_publica)
    firma = cargar_txt(fich_fir)
    clave2 = cargar_txt(clave_publica2)
    firma2 = cargar_txt(clave_privada2)

    p = int(clave["p"], 16)
    q = int(clave["q"], 16)
    g = int(clave["g"], 16)
    y = int(clave["y"], 16)
    r = int(firma["r"], 16)
    s = int(firma["s"], 16)

    p2 = int(clave2["p"], 16)
    q2 = int(clave2["q"], 16)
    g2 = int(clave2["g"], 16)
    y2 = int(clave2["y"], 16)
    x2 = int(firma2["x"], 16)

    _, msg_normal = verificacion_integridad_y_clave(m_origin, r, s, p, q, g, y)
    print(f"Fichero y clave sin alterar: {msg_normal}")

    m_manipul = m_origin.copy()
    if len(m_manipul) > 0:
        m_manipul.invert(0)
    else:
        m_manipul.append(1)

    _, msg_mani = verificacion_integridad_y_clave(m_manipul, r, s, p, q, g, y)
    print(f"Mensaje manipulado: {msg_mani}")

    _, fm1_otr_clav = verificacion_integridad_y_clave(m_origin, r, s, p2, q2, g2, y2)
    print(f"Firma del Usuario 1 verificada con las claves publicas del segundo Usuario: {fm1_otr_clav}")

    r2, s2 = fm.firma(m_origin,p2, q2, g2, x2)
    _, fm2_otr_clav = verificacion_integridad_y_clave(m_origin, r2, s2, p, q, g, y)
    print(f"Firma del Usuario 2 verificada con las claves publicas del primer Usuario: {fm2_otr_clav}")

    _, clav_pub_corrup = verificacion_integridad_y_clave(m_origin, r, s, p, q, g, y ^ 1)
    print(f"Clave publica corrupta: {clav_pub_corrup}")

    _, firm_alt = verificacion_integridad_y_clave(m_origin, r ^ 1, s, p, q, g, y)
    print(f"Firma alterada: {firm_alt}")

    _, fr_rango_r = verificacion_integridad_y_clave(m_origin, 0, s, p, q, g, y)
    print(f"Firma con r fuera de rango: {fr_rango_r}")

    _, fr_rango_s = verificacion_integridad_y_clave(m_origin, r, q, p, q, g, y)
    print(f"Firma con s fuera de rango: {fr_rango_s}")

def calcular_sha256():

    while True:
        menu_sha256()
        opcion = input("Elige una opcion:").strip()

        if opcion == "3":
            break
        elif opcion == "1":
            m = input("Introduce un mensaje:")
            m_bits = texto_a_bitarray(m)
        elif opcion == "2":
            ruta_fich = input("Ruta del fichero para pasar a sha256:").strip() or "texto.txt"
            m_bits = leer_fichero_bitarray(ruta_fich)
        else:
            print("Opcion no valida")
            continue

        bits = fm.sha_256(m_bits)
        hexa = bits.tobytes().hex()

        print(f"Longitud entrada: {len(m_bits)} bits {len(m_bits) // 8} bytes")
        print(f"sha256 en hexadecimal: {hexa} ")
        print(f"sha256 de 256 bits: {bits.to01()}")

        guardar = input("Quiere guardar el resultado en un fichero:").strip().lower()

        if guardar in ("s","si"):
            fich_sal = input("Introduce el nombre del fichero seguido de .txt:").strip() or "sha256.txt"
            guardar_en_txt(fich_sal, {"Longitud_bits":len(m_bits), "Longitud_bytes":(len(m_bits) // 8), "sha256_hex":hexa, "sha256_bin":bits.to01()})
            print("Se ha guardado correctamente")


def menu():
    print("\nSistema de firma DSA (sha-256)")
    print("*" * 20)
    print("1. Generar parametros (p, q, g) y claves (x, y) en fichero")
    print("2. Firmar mensaje por consola")
    print("3. Firmar fichero")
    print("4. Verificar firma de fichero")
    print("5. Calcular hash sha256")
    print("6. Realizar pruebas de manipulacion")
    print("7. Salir")

def menu_sha256():
    print("1. Introduce mensaje por consola")
    print("2. Introduce mensaje desde fichero")
    print("3. Salir")

def main():
    while True:
        menu()

        op = input("Elige una opcion:")

        try:
            if op == "1":
                generar_claves()
            elif op == "2":
                firmar_texto()
            elif op == "3":
                firmar_fichero()
            elif op == "4":
                verificar_firma_fichero()
            elif op == "5":
                calcular_sha256()
            elif op == "6":
                pruebas_manipulacion()
            elif op == "7":
                break
            else:
                print("Opcion introducida no valida")
        except Exception as e:
            print(f"Error: {e}")

if __name__ == "__main__":
    main()