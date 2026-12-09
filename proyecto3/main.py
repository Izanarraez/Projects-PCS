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

def menu():
     print("Sistema de firma DSA (sha-256)")
     print("*" * 20)
     print("1. Generar parametros y claves en fichero")
     print("2. Firmar mensaje por consola")
     print("3. Firmar fichero")
     print("4. Verificar firma de fichero")
     print("5. Realizar pruebas de manipulacion")
     print("6. Salir")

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
                pruebas_manipulacion()
            elif op == "6":
                break
            else:
                print("Opcion introducida no valida")
        except Exception as e:
            print(f"Error: {e}")

if __name__ == "__main__":
    main()