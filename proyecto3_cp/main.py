from bitarray import bitarray
import os
import dsa as dsa
import firma as fm

def leer_fichero(ruta):
    if not os.path.isfile(ruta):
        raise FileNotFoundError("No se encuentra el fichero en la ruta introducida")

    with open(ruta, 'rb') as f:
        return f.read()

def guardar_en_txt(ruta, datos):
    with open(ruta, 'w', encoding='utf-8') as f:
        for clave, valor in datos.items():
            f.write(f"{clave} = {valor}\n")

def cargar_txt(ruta):
    if not os.path.isfile(ruta):
            raise FileNotFoundError("No se encuentra el fichero en la ruta introducida")
    datos = {}
    with open(ruta, 'r', encoding='utf-8') as f:
            for linea in f:
                 linea = linea.strip()

                 if "=" not in linea:
                      raise ValueError(f"Formato invalido")

                 clave, valor = linea.split("=", 1)
                 datos[clave.strip()] = valor.strip()

    return datos

def leer_fichero_bitarray(ruta):
    if not os.path.isfile(ruta):
        raise FileNotFoundError("No se encuentra el fichero en la ruta introducida")

    bits = bitarray(endian='big')
    with open(ruta, 'rb') as f:
        bits.fromfile(f)

    return bits

def texto_a_bitarray(texto):

    bits = bitarray(endian='big')
    bits.frombytes(texto.encode('utf-8'))

    return bits

def verificacion_integridad_y_clave(m, r, s, p, q, g, y):
     if not (0 < r < q and 0 < s < q):
          return False #Valores r y s fuera de rango

     if not (1 < y < p) or dsa.potencia_modular(y, q, p) != 1:
          return False #La clave y ha sido alterada

     if dsa.verificar_firma(m, r, s, p, q, g, y):
          return True
     else:
          return False #Mensaje manipulado o no corresponde la clave


def generar_claves():
     
    t_bits = input("Introduce tamaño de p (2048 o 3072)").strip()
    bits_p = input(t_bits) if t_bits else 2048

    p, q = dsa.generar_p_q(bits_p)
    g = dsa.calcular_g(p, q)
    x, y = dsa.generar_claves(p, q, g)

    clave_publica = input("Nombre de fichero donde se guarda la clave publica ej publica.txt").strip() or "publica.txt"
    clave_privada = input("Nombre de fichero donde se guarda la clave privada ej privada.txt").strip() or "privada.txt"

    guardar_en_txt(clave_publica,{"L":bits_p,"N":256,"p":hex(p),"q":hex(q),"g":hex(g),"y":hex(y)})
    guardar_en_txt(clave_privada,{"p":hex(p),"q":hex(q),"g":hex(g),"x":hex(x),"y":hex(y)})

    print(f"Claves guardadas {clave_publica} y {clave_privada} ")

def firmar_texto():
    clave_privada = input("Nombre del fichero de clave privada").strip() or "privada.txt"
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
    print(f"r = {hex(r)} y s = {hex(s)}")

    _, ver = verificacion_integridad_y_clave(m_bytes, r, s, p, q, g, y)
    print(f"Verificacion: {ver}")

def firmar_fichero():
    ruta_en = input("Introducce la ruta del fichero a firmar").strip() or "entrada.txt"
    clave_privada = input("Introduce la ruta de la clave privada").strip() or "privada.txt"
    ruta_fir = input("Introduce la ruta de salida de firchero firmado").strip() or "firma.txt"

    m_bytes = leer_fichero(ruta_en)
    claves = cargar_txt(clave_privada)

    p = int(claves["p"], 16)
    q = int(claves["q"], 16)
    g = int(claves["g"], 16)
    x = int(claves["x"], 16)

    sha = fm.sha256_bytes(m_bytes).hex()
    r, s = fm.firma(m_bytes,p,q,g,x)

    guardar_en_txt(ruta_fir,{"Ruta de fichero":ruta_en,"sha256":sha,"r":hex(r),"s":hex(s)})

    print(f"Fichero {ruta_en} ha sido firmado")
    print(f"sha-256: {sha}")
    print(f"Ha sido guardado en {ruta_fir}")

def verificar_firma_fichero():

    fich_origin = input("Introducce la ruta del fichero a firmar").strip() or "entrada.txt"
    clave_publica = input("Introduce la ruta de la clave publica").strip() or "publica.txt"
    fich_fir = input("Introduce la ruta de salida de firchero firmado").strip() or "firma.txt"

    m_origin = leer_fichero(fich_origin)
    clave = cargar_txt(clave_publica)
    firma = cargar_txt(fich_fir)

    p = int(clave["p"], 16)
    q = int(clave["q"], 16)
    g = int(clave["g"], 16)
    y = int(clave["y"], 16)
    r = int(clave["r"], 16)
    s = int(clave["s"], 16)

    _, ver = verificacion_integridad_y_clave(m_origin, r, s, p, q, g, y)
    print(f"Verificacion: {ver}")

def pruebas_manipulacion():

    ruta_en = input("Introducce la ruta del fichero original").strip() or "entrada.txt"
    clave_publica = input("Introduce la ruta de la clave publica").strip() or "publica.txt"
    ruta_fir = input("Introduce la ruta de salida de firchero firmado").strip() or "firma.txt"

    m_origin = leer_fichero(ruta_en)
    clave = cargar_txt(clave_publica)
    firma = cargar_txt(ruta_fir)

    p = int(clave["p"], 16)
    q = int(clave["q"], 16)
    g = int(clave["g"], 16)
    y = int(clave["y"], 16)
    r = int(clave["r"], 16)
    s = int(clave["s"], 16)

    _, msg_normal = verificacion_integridad_y_clave(m_origin, r, s, p, q, g, y)
    print(f"Fichero y clave sin alterar {msg_normal}")

    m_manipul = bytes([m_origin[0]^1] + m_origin[1:])
    _, msg_mani = verificacion_integridad_y_clave(m_manipul, r, s, p, q, g, y)
    print(f"Mensaje manipulado {msg_mani}")

    _, otr_clav = dsa.generar_claves(p, q, g)
    _, msg_otr_clav = verificacion_integridad_y_clave(m_origin, r, s, p, q, g, otr_clav)
    print(f"Mensaje con otras claves de otro usuario {msg_otr_clav}")

    _, msg_clav_pub_corrup = verificacion_integridad_y_clave(m_origin, r, s, p, q, g, y ^ 1)
    print(f"Mensaje con clave publica corrupta {msg_otr_clav}")

    _, msg_firm_alt = verificacion_integridad_y_clave(m_origin, r ^ 1, s, p, q, g, y)
    print(f"Firma alterada {msg_firm_alt}")

def calcular_sha256():

    while True:
        menu_sha256()
        opcion = input("Elige una opcion:")

        if opcion == "3":
            break

        if opcion == "1":
            m = input("Introduce un mensaje:")
            m_bits = texto_a_bitarray(m)
        elif opcion == "2":
            ruta_fich = input("Ruta del fichero para pasar a sha256:")
            m_bits = leer_fichero_bitarray(ruta_fich)
        else:
            print("Opcion no valida")

        bits = fm.sha_256(m_bits)
        hexa = bits.tobytes().hex()

        

        


def menu():
    print("Sistema de firma DSA (sha-256)")
    print("*" * 20)
    print("1. Generar parametros y claves en fichero")
    print("2. Firmar mensaje por consola")
    print("3. Firmar fichero")
    print("4. Verificar firma de fichero")
    print("5. Verificar firma de fichero")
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