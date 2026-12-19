#!/usr/bin/env python3
"""
hardscan - Auditor de hardening para Ubuntu 24.04 basado en CIS Benchmark.

Uso:
    sudo python3 auditor.py                      # todos los controles
    sudo python3 auditor.py --control 5.1.20     # solo un control
    sudo python3 auditor.py -c 5.1.20 -c 5.1.16  # varios controles
    sudo python3 auditor.py --json               # salida en JSON
"""

import argparse
import grp
import json
import os
import pwd
import stat
import subprocess
import sys
from datetime import datetime, timezone

import yaml

CONTROLS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "controls.yaml")


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def compare(found, operator, expected):
    """Compara dos valores con un operador. Los operadores numéricos convierten a int."""
    if operator == "==":
        return str(found) == str(expected)
    if operator == "!=":
        return str(found) != str(expected)
    if operator == "<=":
        return int(found) <= int(expected)
    if operator == ">=":
        return int(found) >= int(expected)
    if operator == "<":
        return int(found) < int(expected)
    if operator == ">":
        return int(found) > int(expected)
    raise ValueError(f"Operador no soportado: {operator}")


def run_shell(command):
    """Ejecuta un comando de shell y devuelve su salida (stdout + stderr) limpia."""
    result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=10)
    return (result.stdout + result.stderr).strip()


# ---------------------------------------------------------------------------
# Funciones de comprobación: una por cada "type" del YAML.
# Todas devuelven (passed, found, expected).
# ---------------------------------------------------------------------------

def check_command(control):
    """Ejecuta un comando y comprueba que la salida contiene el texto esperado."""
    output = run_shell(control["command"])
    passed = control["expected"] in output
    found = output if output else "(sin salida)"
    return passed, found, control["expected"]


def check_command_value(control):
    """Ejecuta un comando, toma el último valor de la salida y lo compara con un operador."""
    output = run_shell(control["command"])
    expected = f"{control['operator']} {control['value']}"
    if not output:
        return False, "(sin salida)", expected

    value_found = output.split()[-1]
    passed = compare(value_found, control["operator"], control["value"])
    return passed, output, expected


def check_file_permissions(control):
    """Comprueba permisos máximos, propietario y grupo de un archivo."""
    st = os.stat(control["path"])

    mode = stat.S_IMODE(st.st_mode)
    max_mode = int(control["max_mode"], 8)
    owner = pwd.getpwuid(st.st_uid).pw_name
    group = grp.getgrgid(st.st_gid).gr_name

    # "max_mode" significa "este o más restrictivo":
    # el archivo no puede tener ningún bit de permiso que max_mode no tenga.
    mode_ok = (mode & ~max_mode) == 0
    owner_ok = owner == control["owner"]
    group_ok = group in control["group"]

    passed = mode_ok and owner_ok and group_ok
    found = f"{oct(mode)} {owner}:{group}"
    expected = f"<= {control['max_mode']} {control['owner']}:{'|'.join(control['group'])}"
    return passed, found, expected


def check_package(control):
    """Comprueba que todos los paquetes de la lista estén instalados."""
    missing = []
    for package in control["packages"]:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=${Status}", package],
            capture_output=True,
            text=True,
        )
        if "install ok installed" not in result.stdout:
            missing.append(package)

    passed = len(missing) == 0
    found = "todos instalados" if passed else f"faltan: {', '.join(missing)}"
    expected = f"instalados: {', '.join(control['packages'])}"
    return passed, found, expected


def check_config_value(control):
    """Busca una clave en un archivo de configuración y compara su valor."""
    key = control["key"]
    value_found = None

    with open(control["path"]) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[0] == key:
                value_found = parts[1]  # si la clave aparece varias veces, gana la última

    expected = f"{key} {control['operator']} {control['value']}"
    if value_found is None:
        return False, f"{key} no definido", expected

    passed = compare(value_found, control["operator"], control["value"])
    return passed, f"{key} {value_found}", expected


# Relaciona cada "type" del YAML con su función.
CHECKS = {
    "command": check_command,
    "command_value": check_command_value,
    "file_permissions": check_file_permissions,
    "package": check_package,
    "config_value": check_config_value,
}


# ---------------------------------------------------------------------------
# Ejecución
# ---------------------------------------------------------------------------

def load_controls(path):
    with open(path) as f:
        return yaml.safe_load(f)


def run_control(control):
    """Ejecuta un control y devuelve un diccionario con el resultado."""
    check = CHECKS.get(control["type"])
    if check is None:
        status, found, expected = "ERROR", f"tipo desconocido: {control['type']}", "-"
    else:
        try:
            passed, found, expected = check(control)
            status = "PASS" if passed else "FAIL"
        except Exception as e:
            status, found, expected = "ERROR", str(e), "-"

    return {
        "id": control["id"],
        "title": control["title"],
        "section": control["section"],
        "status": status,
        "found": found,
        "expected": expected,
        "remediation": control["remediation"],
    }


# ---------------------------------------------------------------------------
# Salida
# ---------------------------------------------------------------------------

def print_text(results, summary):
    for r in results:
        print(f"[{r['status']}] {r['id']} {r['title']}")
        if r["status"] != "PASS":
            print(f"       Encontrado: {r['found']}")
            print(f"       Esperado:   {r['expected']}")
            if r["status"] == "FAIL":
                print(f"       Arreglo:    {r['remediation']}")
        print()
    print(f"Resultado: {summary['passed']}/{summary['total']} controles OK ({summary['score']}%)")
    if summary["errors"]:
        print(f"Errores: {summary['errors']}")


def print_json(results, summary):
    report = {
        "tool": "hardscan",
        "benchmark": "CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0",
        "hostname": os.uname().nodename,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "results": results,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))


# ---------------------------------------------------------------------------
# Programa principal
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Auditor de hardening para Ubuntu 24.04 basado en CIS Benchmark."
    )
    parser.add_argument(
        "-c", "--control",
        action="append",
        metavar="ID",
        help="ejecutar solo este control (se puede repetir)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="mostrar el resultado en formato JSON",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    if os.geteuid() != 0 and not args.json:
        print("Aviso: ejecuta con sudo, si no varios controles darán ERROR o resultados falsos.\n")

    controls = load_controls(CONTROLS_FILE)

    if args.control:
        controls = [c for c in controls if c["id"] in args.control]
        if not controls:
            print(f"No existe ningún control con ID: {', '.join(args.control)}", file=sys.stderr)
            sys.exit(2)

    results = [run_control(c) for c in controls]

    total = len(results)
    passed = sum(1 for r in results if r["status"] == "PASS")
    summary = {
        "total": total,
        "passed": passed,
        "failed": sum(1 for r in results if r["status"] == "FAIL"),
        "errors": sum(1 for r in results if r["status"] == "ERROR"),
        "score": round(passed / total * 100) if total else 0,
    }

    if args.json:
        print_json(results, summary)
    else:
        print_text(results, summary)

    # Código de salida distinto de 0 si algo falla: útil para scripts y CI.
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()