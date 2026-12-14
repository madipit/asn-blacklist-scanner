# -*- coding: utf-8 -*-
"""
v3 - Escaneo de listas negras de TODO el espacio IP de un AS (cualquier
sistema autonomo publico), sin consultar IP por IP.

Metodo: se descargan listas negras publicas completas y se cruzan en local
con los prefijos del AS. Cero consultas por IP, sin API key, sin cuota.

Fuentes:
  - RIPEstat announced-prefixes : prefijos que anuncia el AS.
  - Spamhaus DROP (oficial)     : bloques "no rutear".
  - FireHOL blocklist-ipsets    : listas publicas agregadas (GitHub, se
                                  actualizan a diario). Ver LISTAS abajo.

Salida (carpeta escaneo_<AS>_<fecha>):
  - Informe PDF, resumen_prefijos.csv, entradas_listadas.csv
  - raw/ : listas descargadas y respuesta de RIPEstat (trazabilidad)

Uso:
  python scan_asn_blacklists.py
  python scan_asn_blacklists.py --asn AS64500
  python scan_asn_blacklists.py --prefijos prefijos.txt
  python scan_asn_blacklists.py --muestra 3
  python scan_asn_blacklists.py --incluir-ipv6

Criterio: LIMPIO = ninguna IP del prefijo aparece en ninguna de las listas
descargadas en la fecha del informe. No cubre listas DNSBL que solo se
consultan IP a IP (p. ej. Spamhaus ZEN/SBL, Barracuda); para eso esta el
script de certificados por IP (MxToolbox).
"""

import argparse
import csv
import ipaddress
import json
import os
import sys
import time
from datetime import datetime, timezone

import requests
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

RIPESTAT = "https://stat.ripe.net/data/announced-prefixes/data.json"
SOURCEAPP = "asn-blacklist-scanner"
FIREHOL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/"

# nombre visible -> (url, descripcion)
LISTAS = {
    "Spamhaus DROP": ("https://www.spamhaus.org/drop/drop_v4.json",
                      "Bloques secuestrados o de spam profesional; no rutear"),
    "FireHOL Level 1": (FIREHOL + "firehol_level1.netset",
                        "Ataques graves: DROP/EDROP, Feodo, DShield, bogons"),
    "FireHOL Level 2": (FIREHOL + "firehol_level2.netset",
                        "Ataques recientes (48 h): blocklist.de, etc."),
    "FireHOL Level 3": (FIREHOL + "firehol_level3.netset",
                        "Ataques últimos 30 días: CI Army, malware, etc."),
    "FireHOL Abusers 30d": (FIREHOL + "firehol_abusers_30d.netset",
                            "Abusos reportados en 30 días (agregado)"),
    "blocklist.de": (FIREHOL + "blocklist_de.ipset",
                     "Ataques SSH, mail, FTP, web (48 h)"),
    "CI Army": (FIREHOL + "ciarmy.ipset", "IPs con mala reputación (CINS)"),
    "ET Compromised": (FIREHOL + "et_compromised.ipset",
                       "Hosts comprometidos (Emerging Threats)"),
    "DShield": (FIREHOL + "dshield.netset", "Top 20 redes atacantes (SANS)"),
    "StopForumSpam 30d": (FIREHOL + "stopforumspam_30d.ipset",
                          "Spam en foros/formularios (30 días)"),
}
MAX_FILAS_PDF = 400


# ---------------------------------------------------------------- utilidades
def descargar(url, raw_dir, nombre, intentos=3):
    for i in range(intentos):
        try:
            r = requests.get(url, timeout=120)
            if r.status_code in (429, 503):
                time.sleep(10 * (i + 1))
                continue
            r.raise_for_status()
            with open(os.path.join(raw_dir, nombre), "w",
                      encoding="utf-8") as f:
                f.write(r.text)
            return r.text
        except requests.RequestException:
            if i == intentos - 1:
                raise
            time.sleep(5 * (i + 1))
    raise RuntimeError(f"Sin respuesta valida de {url}")


def parsear_lista(texto):
    """Devuelve (redes, fecha_fuente). Acepta netset/ipset y NDJSON de Spamhaus."""
    redes, fecha = [], ""
    for linea in texto.splitlines():
        s = linea.strip()
        if not s:
            continue
        if s.startswith("#") or s.startswith(";"):
            if "Source File Date:" in s:
                bruto = s.split("Source File Date:", 1)[1].strip()
                try:   # "Sun Oct 18 04:59:51 UTC 2026" -> "18/10/2026 04:59 UTC"
                    fecha = datetime.strptime(bruto, "%a %b %d %H:%M:%S UTC %Y"
                                              ).strftime("%d/%m/%Y %H:%M UTC")
                except ValueError:
                    fecha = bruto
            continue
        if s.startswith("{"):
            try:
                o = json.loads(s)
            except ValueError:
                continue
            if "cidr" in o:
                s = o["cidr"]
            else:
                if o.get("timestamp"):
                    fecha = datetime.fromtimestamp(
                        int(o["timestamp"]), tz=timezone.utc
                    ).strftime("%d/%m/%Y %H:%M UTC")
                continue
        token = s.split()[0].split(";")[0]
        try:
            redes.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            pass
    return redes, fecha


def prefijos_anunciados(asn, raw_dir):
    r = requests.get(RIPESTAT, params={"resource": asn, "sourceapp": SOURCEAPP},
                     timeout=90)
    r.raise_for_status()
    with open(os.path.join(raw_dir, "announced-prefixes.json"), "w",
              encoding="utf-8") as f:
        f.write(r.text)
    data = r.json().get("data", {})
    return [p["prefix"] for p in data.get("prefixes", []) if p.get("prefix")]


def leer_prefijos(ruta):
    out = []
    with open(ruta, encoding="utf-8-sig") as f:
        for linea in f:
            v = linea.strip()
            if v and not v.startswith("#"):
                out.append(str(ipaddress.ip_network(v, strict=False)))
    return out


def recortar(n, base):
    """Parte de la red n que cae dentro de base (o None)."""
    if n.version != base.version or not n.overlaps(base):
        return None
    return n if n.subnet_of(base) else base


# ---------------------------------------------------------------------- PDF
def estilo_tabla():
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3B57")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#F2F5F8")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ])


def fmt(n):
    return f"{n:,}".replace(",", ".")


def generar_pdf(ruta, asn, resumen, entradas, fuentes, fecha, errores):
    est = getSampleStyleSheet()
    est["BodyText"].fontSize = 7.5
    est["BodyText"].leading = 9
    doc = SimpleDocTemplate(ruta, pagesize=A4, leftMargin=1.6 * cm,
                            rightMargin=1.6 * cm, topMargin=1.6 * cm,
                            bottomMargin=1.6 * cm)
    el = []
    tot = sum(r["ips_total"] for r in resumen)
    lis = sum(r["ips_listadas"] for r in resumen)
    con = [r for r in resumen if r["ips_listadas"] > 0]

    titulo = asn
    el.append(Paragraph(f"Informe de listas negras — {titulo}", est["Title"]))
    el.append(Paragraph(f"Fecha del informe: {fecha}", est["Normal"]))
    el.append(Paragraph(
        "Método: descarga de listas negras públicas completas y cruce local "
        "con los prefijos anunciados. LIMPIO = ninguna IP del prefijo aparece "
        "en las listas consultadas en la fecha del informe. No incluye DNSBL "
        "que solo admiten consulta IP a IP (p. ej. Spamhaus ZEN, Barracuda).",
        est["Normal"]))
    el.append(Spacer(1, 10))

    pct = (100.0 * (tot - lis) / tot) if tot else 0
    n_ok = len([f for f in fuentes if f["ok"]])
    if lis == 0:
        concl = (f"<b>Conclusión:</b> ninguna de las {fmt(tot)} direcciones IP "
                 f"de los {len(resumen)} prefijos analizados figura en las "
                 f"{n_ok} listas negras consultadas.")
    else:
        concl = (f"<b>Conclusión:</b> {fmt(lis)} de {fmt(tot)} direcciones IP "
                 f"({len(con)} de {len(resumen)} prefijos) figuran en al menos "
                 "una lista negra. Detalle en el anexo.")
    el.append(Paragraph(concl, est["Normal"]))
    el.append(Spacer(1, 8))
    t = Table([["Indicador", "Valor"],
               ["Prefijos analizados", str(len(resumen))],
               ["Direcciones IP analizadas", fmt(tot)],
               ["IPs en al menos una lista", fmt(lis)],
               ["IPs limpias", fmt(tot - lis)],
               ["% limpio", f"{pct:.3f} %".replace(".", ",")],
               ["Prefijos con alguna IP listada", f"{len(con)} de {len(resumen)}"]],
              colWidths=[8 * cm, 5 * cm])
    t.setStyle(estilo_tabla())
    el.append(t)
    el.append(Spacer(1, 12))

    el.append(Paragraph("Fuentes consultadas", est["Heading3"]))
    filas = [["Lista", "Descripción", "Entradas", "Fecha de la lista"]]
    for f in fuentes:
        filas.append([f["nombre"], Paragraph(f["descripcion"], est["BodyText"]),
                      fmt(f["entradas"]) if f["ok"] else "ERROR",
                      f["fecha"] or "-"])
    t = Table(filas, colWidths=[3.4 * cm, 7.6 * cm, 2 * cm, 4.6 * cm],
              repeatRows=1)
    t.setStyle(estilo_tabla())
    el.append(t)

    el.append(PageBreak())
    el.append(Paragraph("Detalle por prefijo", est["Heading2"]))
    filas = [["Prefijo", "IPs", "IPs listadas", "% limpio", "Listas", "Estado"]]
    for r in resumen:
        filas.append([r["prefijo"], fmt(r["ips_total"]), fmt(r["ips_listadas"]),
                      f'{r["pct_limpio"]:.2f}'.replace(".", ","),
                      Paragraph(r["listas"] or "-", est["BodyText"]),
                      r["estado"]])
    t = Table(filas, colWidths=[3.3 * cm, 1.8 * cm, 2 * cm, 1.6 * cm,
                                5.4 * cm, 3.5 * cm], repeatRows=1)
    t.setStyle(estilo_tabla())
    el.append(t)

    if entradas:
        el.append(PageBreak())
        el.append(Paragraph("Anexo — IPs / bloques listados", est["Heading2"]))
        if len(entradas) > MAX_FILAS_PDF:
            el.append(Paragraph(
                f"Se muestran {MAX_FILAS_PDF} de {len(entradas)} entradas. "
                "Detalle completo en entradas_listadas.csv.", est["Normal"]))
        filas = [["Prefijo", "IP / bloque listado", "IPs", "Lista"]]
        for e in entradas[:MAX_FILAS_PDF]:
            filas.append([e["prefijo_origen"], e["listado"],
                          fmt(e["ips"]), e["lista"]])
        t = Table(filas, colWidths=[4 * cm, 4.5 * cm, 2 * cm, 7 * cm],
                  repeatRows=1)
        t.setStyle(estilo_tabla())
        el.append(t)

    if errores:
        el.append(Spacer(1, 10))
        el.append(Paragraph("Listas no descargadas: " + "; ".join(errores),
                            est["Normal"]))
    doc.build(el)


# --------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--asn", help="sistema autonomo, p. ej. AS64500")
    ap.add_argument("--prefijos", help="archivo con prefijos (uno por linea)")
    ap.add_argument("--muestra", type=int, default=0)
    ap.add_argument("--incluir-ipv6", action="store_true")
    args = ap.parse_args()
    if not args.asn and not args.prefijos:
        ap.error("indica --asn o --prefijos")
    if not args.asn:
        args.asn = "PREFIJOS"

    sello = datetime.now().strftime("%Y%m%d_%H%M%S")
    carpeta = f"escaneo_{args.asn}_{sello}"
    raw = os.path.join(carpeta, "raw")
    os.makedirs(raw, exist_ok=True)

    if args.prefijos:
        prefijos = leer_prefijos(args.prefijos)
    else:
        print(f"Obteniendo prefijos anunciados por {args.asn} (RIPEstat)...")
        prefijos = prefijos_anunciados(args.asn, raw)
    if not args.incluir_ipv6:
        prefijos = [p for p in prefijos if ":" not in p]
    if args.muestra:
        prefijos = prefijos[:args.muestra]
    if not prefijos:
        sys.exit("No hay prefijos que analizar.")
    bases = [ipaddress.ip_network(p, strict=False) for p in prefijos]
    print(f"Prefijos a analizar: {len(bases)}")

    fuentes, errores = [], []
    # por prefijo: lista de (red_recortada, lista)
    hallazgos = {str(b): [] for b in bases}
    for nombre, (url, desc) in LISTAS.items():
        archivo = nombre.replace(" ", "_").replace(".", "") + ".txt"
        try:
            texto = descargar(url, raw, archivo)
        except Exception as e:
            errores.append(f"{nombre} ({str(e)[:60]})")
            fuentes.append({"nombre": nombre, "descripcion": desc,
                            "entradas": 0, "fecha": "", "ok": False})
            print(f"  {nombre}: ERROR {e}")
            continue
        redes, fecha = parsear_lista(texto)
        fuentes.append({"nombre": nombre, "descripcion": desc,
                        "entradas": len(redes), "fecha": fecha, "ok": True})
        n_hits = 0
        for n in redes:
            for b in bases:
                c = recortar(n, b)
                if c is not None:
                    hallazgos[str(b)].append((c, nombre))
                    n_hits += 1
        print(f"  {nombre}: {len(redes)} entradas, {n_hits} coincidencias")

    resumen, entradas = [], []
    for b in bases:
        h = hallazgos[str(b)]
        listadas = sum(x.num_addresses for x in
                       ipaddress.collapse_addresses([c for c, _ in h])) if h else 0
        total = b.num_addresses
        nombres = sorted({l for _, l in h})
        estado = "LIMPIO" if listadas == 0 else (
            "LISTADO COMPLETO" if listadas == total else "PARCIALMENTE LISTADO")
        resumen.append({"prefijo": str(b), "ips_total": total,
                        "ips_listadas": listadas,
                        "pct_limpio": 100.0 * (total - listadas) / total,
                        "listas": ", ".join(nombres), "estado": estado})
        # entradas unicas por (bloque, lista)
        vistos = set()
        for c, l in sorted(h, key=lambda x: (x[0].network_address, x[1])):
            k = (str(c), l)
            if k in vistos:
                continue
            vistos.add(k)
            entradas.append({"prefijo_origen": str(b), "listado": str(c),
                             "ips": c.num_addresses, "lista": l})
        print(f"{b} -> {estado} ({listadas} IPs listadas)")

    with open(os.path.join(carpeta, "resumen_prefijos.csv"), "w",
              newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(resumen[0].keys()), delimiter=";")
        w.writeheader()
        w.writerows(resumen)
    with open(os.path.join(carpeta, "entradas_listadas.csv"), "w",
              newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=["prefijo_origen", "listado", "ips",
                                          "lista"], delimiter=";")
        w.writeheader()
        w.writerows(entradas)

    ruta_pdf = os.path.join(carpeta, f"Informe_listas_negras_{args.asn}.pdf")
    generar_pdf(ruta_pdf, args.asn, resumen, entradas, fuentes,
                datetime.now().strftime("%d/%m/%Y %H:%M"), errores)
    print(f"\nListo. Carpeta: {carpeta}\nPDF: {ruta_pdf}")


if __name__ == "__main__":
    main()
