# -*- coding: utf-8 -*-
"""
v3 - Consulta una lista de IPs o rangos en la API de blacklist de MxToolbox y genera:
  - PDF informe con resumen, IPs limpias y anexo de IPs listadas/no concluyentes
  - CSV con el detalle completo (trazabilidad)
  - Un certificado PDF por cada IP LIMPIA (carpeta certificados_<fecha>)

Uso:
  set MXTOOLBOX_KEY=tu-api-key-uuid
  python mxtoolbox_clean_ips.py ips.txt --muestra 3
  python mxtoolbox_clean_ips.py ips.txt --emisor "Nombre Apellido - Departamento"
  python mxtoolbox_clean_ips.py ips.txt --sin-certificados

  python mxtoolbox_clean_ips.py ips.txt --reanudar ips_blacklist_<fecha>.csv
  python mxtoolbox_clean_ips.py ips.txt --solo-contar

ips.txt: una entrada por linea. Formatos aceptados:
  192.0.2.10                 IP suelta
  192.0.2.0/24               rango CIDR (se consultan las IPs de host)
  192.0.2.10-192.0.2.50      rango inicio-fin
Lineas vacias y las que empiezan por # se ignoran.
"""

import argparse
import csv
import hashlib
import ipaddress
import os
import sys
import time
from datetime import datetime

import requests
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

API_URL = "https://api.mxtoolbox.com/api/v1/Lookup/blacklist/"
USAGE_URL = "https://api.mxtoolbox.com/api/v1/Usage"
MAX_POR_ENTRADA = 4096  # tope de IPs por linea (evita expandir rangos enormes)
PAUSA_SEG = 1.5        # pausa entre consultas para no saturar la cuota
REINTENTOS_429 = 3     # reintentos ante limitacion de la API (429 o 403)


def expandir(v):
    """Devuelve la lista de IPs de una entrada (IP, CIDR o inicio-fin)."""
    if "/" in v:
        red = ipaddress.ip_network(v, strict=False)
        if red.num_addresses > MAX_POR_ENTRADA + 2:
            raise ValueError(f"rango demasiado grande ({red.num_addresses})")
        hosts = list(red.hosts()) or [red.network_address]
        return [str(x) for x in hosts]
    if "-" in v:
        a, b = [ipaddress.ip_address(x.strip()) for x in v.split("-", 1)]
        if a.version != b.version or int(b) < int(a):
            raise ValueError("rango inicio-fin no valido")
        n = int(b) - int(a) + 1
        if n > MAX_POR_ENTRADA:
            raise ValueError(f"rango demasiado grande ({n})")
        return [str(ipaddress.ip_address(int(a) + i)) for i in range(n)]
    return [str(ipaddress.ip_address(v))]


def leer_ips(ruta):
    ips, invalidas, entradas = [], [], []
    vistos = set()
    with open(ruta, encoding="utf-8-sig") as f:
        for linea in f:
            v = linea.strip()
            if not v or v.startswith("#"):
                continue
            try:
                lista = expandir(v)
            except ValueError as e:
                invalidas.append(f"{v} ({e})" if "/" in v or "-" in v else v)
                continue
            entradas.append(v)
            for ip in lista:
                if ip not in vistos:
                    vistos.add(ip)
                    ips.append(ip)
    return ips, invalidas, entradas


def leer_csv_previo(ruta):
    """Carga resultados definitivos (LIMPIA/LISTADA) de una ejecucion anterior."""
    previos = {}
    with open(ruta, encoding="utf-8-sig") as f:
        for row in csv.DictReader(f, delimiter=";"):
            if row.get("estado") not in ("LIMPIA", "LISTADA"):
                continue
            r = dict(row)
            for k in ("n_passed", "n_failed", "n_timeouts", "n_warnings"):
                try:
                    r[k] = int(r.get(k) or 0)
                except ValueError:
                    r[k] = 0
            r["listas_passed"] = [x for x in (row.get("listas_passed") or "")
                                  .split("|") if x]
            r["previo"] = True
            previos[r["ip"]] = r
    return previos


def mostrar_uso(api_key):
    """Muestra la respuesta del endpoint Usage (cuota) tal cual la da la API."""
    try:
        r = requests.get(USAGE_URL, headers={"Authorization": api_key,
                                             "Accept": "application/json"},
                         timeout=30)
        print(f"Cuota MxToolbox (Usage, HTTP {r.status_code}): {r.text[:300]}")
    except requests.RequestException as e:
        print(f"No se pudo consultar la cuota: {e}")


def consultar(ip, api_key):
    headers = {"Authorization": api_key, "Accept": "application/json"}
    for intento in range(REINTENTOS_429 + 1):
        try:
            r = requests.get(API_URL, params={"argument": ip},
                             headers=headers, timeout=60)
        except requests.RequestException as e:
            return {"estado": "ERROR", "detalle": f"Conexion: {e}"}
        if r.status_code in (403, 429) and intento < REINTENTOS_429:
            time.sleep(15 * (2 ** intento))   # backoff exponencial
            continue
        if r.status_code in (403, 429):
            return {"estado": "ERROR", "detalle": "LIMITE: HTTP "
                    f"{r.status_code} persistente (cuota o rate limit)"}
        if r.status_code != 200:
            return {"estado": "ERROR",
                    "detalle": f"HTTP {r.status_code}: {r.text[:200]}"}
        data = r.json()
        if data.get("Errors"):
            return {"estado": "ERROR", "detalle": str(data["Errors"])[:200]}
        failed = data.get("Failed") or []
        timeouts = data.get("Timeouts") or []
        warnings = data.get("Warnings") or []
        passed = data.get("Passed") or []
        if failed:
            estado = "LISTADA"
        elif timeouts:
            estado = "NO CONCLUYENTE"   # alguna blacklist no respondio
        else:
            estado = "LIMPIA"
        return {
            "estado": estado,
            "n_passed": len(passed),
            "n_failed": len(failed),
            "n_timeouts": len(timeouts),
            "n_warnings": len(warnings),
            "listas_failed": "; ".join(x.get("Name", "") for x in failed),
            "listas_passed": [x.get("Name", "") for x in passed],
            "detalle": "",
        }
    return {"estado": "ERROR", "detalle": "LIMITE: 403/429 persistente (cuota o rate limit)"}


def estilo_tabla():
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3B57")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#F2F5F8")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ])


def generar_pdf(ruta_pdf, resultados, invalidas, fecha, entradas, pendientes):
    estilos = getSampleStyleSheet()
    doc = SimpleDocTemplate(ruta_pdf, pagesize=A4,
                            leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                            topMargin=1.8 * cm, bottomMargin=1.8 * cm)
    el = []

    def tabla(filas, anchos):
        t = Table(filas, colWidths=anchos, repeatRows=1)
        t.setStyle(estilo_tabla())
        return t

    cuenta = {}
    for r in resultados:
        cuenta[r["estado"]] = cuenta.get(r["estado"], 0) + 1

    el.append(Paragraph("Informe de reputación de IPs (MxToolbox Blacklist)",
                        estilos["Title"]))
    el.append(Paragraph(f"Fecha del informe: {fecha}", estilos["Normal"]))
    el.append(Paragraph("Rango(s) consultado(s): " + ", ".join(entradas),
                        estilos["Normal"]))
    el.append(Paragraph(
        "Fuente: API MxToolbox, Lookup/blacklist. Criterio: LIMPIA = 0 listas "
        "con resultado Failed y 0 timeouts. Resultado válido solo a la fecha "
        "de consulta.", estilos["Normal"]))
    el.append(Spacer(1, 10))

    resumen = [["Estado", "Nº IPs"]]
    for k in ["LIMPIA", "LISTADA", "NO CONCLUYENTE", "ERROR"]:
        resumen.append([k, str(cuenta.get(k, 0))])
    resumen.append(["Entradas inválidas (no IP)", str(len(invalidas))])
    resumen.append(["Pendientes (no consultadas por cuota)", str(len(pendientes))])
    el.append(tabla(resumen, [8 * cm, 3 * cm]))
    el.append(Spacer(1, 14))

    limpias = [r for r in resultados if r["estado"] == "LIMPIA"]
    el.append(Paragraph(f"IPs limpias ({len(limpias)})", estilos["Heading2"]))
    if limpias:
        filas = [["IP", "Listas OK", "Avisos", "Fecha consulta",
                  "ID verificación"]]
        filas += [[r["ip"], str(r.get("n_passed", "")),
                   str(r.get("n_warnings", "")), r.get("fecha_consulta", ""),
                   r.get("id_verif", "")] for r in limpias]
        el.append(tabla(filas, [3.6 * cm, 2 * cm, 1.6 * cm, 3.6 * cm,
                                4.4 * cm]))
    else:
        el.append(Paragraph("Ninguna.", estilos["Normal"]))

    resto = [r for r in resultados if r["estado"] != "LIMPIA"]
    if resto or invalidas or pendientes:
        el.append(PageBreak())
        el.append(Paragraph("Anexo — IPs no limpias o sin resultado",
                            estilos["Heading2"]))
        if resto:
            filas = [["IP", "Estado", "Detalle"]]
            for r in resto:
                det = r.get("listas_failed") or r.get("detalle") or \
                    f"{r.get('n_timeouts', 0)} timeouts"
                filas.append([r["ip"], r["estado"],
                              Paragraph(det, estilos["BodyText"])])
            el.append(tabla(filas, [4 * cm, 3.2 * cm, 10 * cm]))
        if pendientes:
            el.append(Spacer(1, 10))
            el.append(Paragraph(
                f"IPs pendientes de consulta ({len(pendientes)}): ejecutar de "
                "nuevo con --reanudar sobre el CSV de esta ejecución. "
                + ", ".join(pendientes[:200])
                + (" ..." if len(pendientes) > 200 else ""), estilos["Normal"]))
        if invalidas:
            el.append(Spacer(1, 10))
            el.append(Paragraph("Entradas descartadas (formato no válido): "
                                + ", ".join(invalidas), estilos["Normal"]))

    doc.build(el)


def id_verificacion(r, fecha_iso):
    """Huella reproducible: IP + fecha + listas comprobadas."""
    base = r["ip"] + "|" + fecha_iso + "|" + "|".join(
        sorted(r.get("listas_passed", [])))
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:16].upper()


def generar_certificado(ruta_pdf, r, fecha, emisor):
    estilos = getSampleStyleSheet()
    centro = ParagraphStyle("centro", parent=estilos["Normal"],
                            alignment=1, fontSize=11, leading=15)
    peq = ParagraphStyle("peq", parent=estilos["Normal"],
                         fontSize=7, leading=8.5,
                         textColor=colors.HexColor("#444444"))

    doc = SimpleDocTemplate(ruta_pdf, pagesize=A4,
                            leftMargin=2.2 * cm, rightMargin=2.2 * cm,
                            topMargin=2.2 * cm, bottomMargin=2 * cm)
    el = []
    el.append(Paragraph("Certificado de verificación de reputación de IP",
                        estilos["Title"]))
    el.append(Spacer(1, 6))
    el.append(Paragraph(
        "Se certifica que la dirección IP indicada <b>no figuraba en ninguna "
        "de las listas negras (blacklists) consultadas</b> en la fecha y hora "
        "de la verificación.", centro))
    el.append(Spacer(1, 16))

    datos = [
        ["Dirección IP", r["ip"]],
        ["Resultado", "LIMPIA — 0 listas con incidencia, 0 sin respuesta"],
        ["Listas consultadas", str(r.get("n_passed", 0))],
        ["Avisos (warnings)", str(r.get("n_warnings", 0))],
        ["Fecha y hora de consulta", fecha],
        ["Fuente de datos", "API MxToolbox — Lookup/blacklist"],
        ["Emitido por", emisor],
        ["ID de verificación", r.get("id_verif", "")],
    ]
    t = Table(datos, colWidths=[5.5 * cm, 11 * cm])
    t.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8EEF4")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#9AA8B6")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    el.append(t)
    el.append(Spacer(1, 16))

    listas = r.get("listas_passed", [])
    if listas:
        el.append(Paragraph("Listas negras consultadas", estilos["Heading3"]))
        # 4 columnas para que quepan en una pagina
        cols = 4
        filas = [listas[i:i + cols] for i in range(0, len(listas), cols)]
        filas[-1] += [""] * (cols - len(filas[-1]))
        tl = Table([[Paragraph(x, peq) for x in f] for f in filas],
                   colWidths=[4.15 * cm] * cols)
        tl.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 1),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
        ]))
        el.append(tl)
        el.append(Spacer(1, 14))

    el.append(Paragraph(
        "Alcance: este certificado refleja únicamente el estado de la IP en "
        "las listas consultadas y en el momento indicado. La reputación de "
        "una IP puede cambiar en cualquier momento. Documento generado "
        "automáticamente a partir de datos de MxToolbox; no es un documento "
        "emitido por MxToolbox. El ID de verificación permite cotejar este "
        "certificado con el CSV de la consulta.", peq))

    doc.build(el)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("archivo_ips")
    ap.add_argument("--muestra", type=int, default=0,
                    help="procesar solo las N primeras IPs")
    ap.add_argument("--emisor", default="Verificación automatizada",
                    help="nombre/departamento que figura como emisor")
    ap.add_argument("--sin-certificados", action="store_true",
                    help="no generar certificados individuales")
    ap.add_argument("--reanudar", metavar="CSV",
                    help="CSV de una ejecucion anterior: no repite IPs ya "
                         "resueltas (LIMPIA/LISTADA) y las incluye en el informe")
    ap.add_argument("--solo-contar", action="store_true",
                    help="mostrar cuantas IPs se consultarian y la cuota, sin consultar")
    args = ap.parse_args()

    api_key = os.environ.get("MXTOOLBOX_KEY", "").strip()
    if not api_key:
        sys.exit("Falta la variable de entorno MXTOOLBOX_KEY.")

    ips, invalidas, entradas = leer_ips(args.archivo_ips)
    previos = leer_csv_previo(args.reanudar) if args.reanudar else {}
    a_consultar = [ip for ip in ips if ip not in previos]
    if args.muestra:
        a_consultar = a_consultar[:args.muestra]
        ips = [ip for ip in ips if ip in previos or ip in a_consultar]
    if not ips:
        sys.exit("No hay IPs válidas en el archivo.")

    print(f"IPs totales: {len(ips)} | ya resueltas: "
          f"{len([i for i in ips if i in previos])} | a consultar: "
          f"{len(a_consultar)} | entradas no válidas: {len(invalidas)}")
    mostrar_uso(api_key)
    if args.solo_contar:
        return

    ahora = datetime.now()
    fecha = ahora.strftime("%Y-%m-%d %H:%M")
    sello = ahora.strftime("%Y%m%d_%H%M%S")
    resultados = [previos[ip] for ip in ips if ip in previos]
    pendientes = []
    for i, ip in enumerate(a_consultar, 1):
        res = consultar(ip, api_key)
        res["ip"] = ip
        res["fecha_consulta"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if res["estado"] == "LIMPIA":
            res["id_verif"] = id_verificacion(res, res["fecha_consulta"])
        resultados.append(res)
        print(f"[{i}/{len(a_consultar)}] {ip} -> {res['estado']}")
        if res["estado"] == "ERROR" and res.get("detalle", "").startswith("LIMITE"):
            resultados.pop()   # no cuenta como resultado: queda pendiente
            pendientes = a_consultar[i - 1:]
            print(f"Límite de la API alcanzado. Quedan {len(pendientes)} IPs "
                  "pendientes. Se genera informe con lo procesado.")
            break
        time.sleep(PAUSA_SEG)

    base = os.path.splitext(args.archivo_ips)[0]
    ruta_csv = f"{base}_blacklist_{sello}.csv"
    ruta_pdf = f"{base}_IPs_limpias_{sello}.pdf"

    orden = {ip: n for n, ip in enumerate(ips)}
    resultados.sort(key=lambda r: orden.get(r["ip"], 0))

    campos = ["ip", "estado", "fecha_consulta", "id_verif", "n_passed",
              "n_failed", "n_timeouts", "n_warnings", "listas_failed",
              "detalle", "listas_passed"]
    with open(ruta_csv, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=campos, delimiter=";",
                           extrasaction="ignore")
        w.writeheader()
        for r in resultados:
            fila = dict(r)
            fila["listas_passed"] = "|".join(r.get("listas_passed", []))
            w.writerow(fila)

    generar_pdf(ruta_pdf, resultados, invalidas, fecha, entradas, pendientes)
    print(f"\nCSV: {ruta_csv}\nPDF: {ruta_pdf}")

    if not args.sin_certificados:
        # Las IPs reanudadas ya tienen certificado de la ejecucion anterior
        limpias = [r for r in resultados
                   if r["estado"] == "LIMPIA" and not r.get("previo")]
        if limpias:
            carpeta = os.path.join(os.path.dirname(os.path.abspath(ruta_pdf)),
                                   f"certificados_{sello}")
            os.makedirs(carpeta, exist_ok=True)
            for r in limpias:
                nombre = "Certificado_IP_" + r["ip"].replace(":", "-") + ".pdf"
                generar_certificado(os.path.join(carpeta, nombre), r,
                                    r["fecha_consulta"], args.emisor)
            print(f"Certificados ({len(limpias)}): {carpeta}")
        else:
            print("Sin IPs limpias nuevas: no se generan certificados.")


if __name__ == "__main__":
    main()
