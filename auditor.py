#!/usr/bin/env python3
"""
hardscan - Auditor de hardening para Ubuntu 24.04 basado en CIS Benchmark.
Uso: sudo python3 auditor.py
"""

import grp
import os
import pwd
import stat
import subprocess
import sys

import yaml

CONTROLS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "controls.yaml")


# ---------------------------------------------------------------------------
# Funciones de comprobación: una por cada "type" del YAML.
# Todas devuelven (passed, found, expected).
# ---------------------------------------------------------------------------

def check_command(control):
    """Ejecuta un comando y comprueba que la salida contiene el texto esperado."""
    result = subprocess.run(
        control["command"],
        shell=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    output = (result.stdout + result.stderr).strip()
    passed = control["expected"] in output
    found = output if output else "(sin salida)"
    return passed, found, control["expected"]


def check_file_permissions(control):
    """Comprueba permisos máximos, propietario y grupo de un archivo."""
    path = control["path"]
    st = os.stat(path)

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

    operator = control["operator"]
    if operator == "<=":
        passed = int(value_found) <= int(control["value"])
    elif operator == "==":
        passed = value_found == str(control["value"])
    else:
        raise ValueError(f"Operador no soportado: {operator}")

    return passed, f"{key} {value_found}", expected


# Relaciona cada "type" del YAML con su función.
CHECKS = {
    "command": check_command,
    "file_permissions": check_file_permissions,
    "package": check_package,
    "config_value": check_config_value,
}


# ---------------------------------------------------------------------------
# Programa principal
# ---------------------------------------------------------------------------

def load_controls(path):
    with open(path) as f:
        return yaml.safe_load(f)


def run_control(control):
    """Ejecuta un control y devuelve (estado, found, expected)."""
    check = CHECKS.get(control["type"])
    if check is None:
        return "ERROR", f"tipo desconocido: {control['type']}", "-"
    try:
        passed, found, expected = check(control)
        return ("PASS" if passed else "FAIL"), found, expected
    except Exception as e:
        return "ERROR", str(e), "-"


def main():
    if os.geteuid() != 0:
        print("Aviso: ejecuta con sudo, si no varios controles darán ERROR o resultados falsos.\n")

    controls = load_controls(CONTROLS_FILE)
    passed_count = 0

    for control in controls:
        status, found, expected = run_control(control)
        print(f"[{status}] {control['id']} {control['title']}")

        if status == "PASS":
            passed_count += 1
        else:
            print(f"       Encontrado: {found}")
            print(f"       Esperado:   {expected}")
            if status == "FAIL":
                print(f"       Arreglo:    {control['remediation']}")
        print()

    total = len(controls)
    percent = round(passed_count / total * 100) if total else 0
    print(f"Resultado: {passed_count}/{total} controles OK ({percent}%)")

    # Código de salida distinto de 0 si algo falla: útil para scripts y CI.
    sys.exit(0 if passed_count == total else 1)


if __name__ == "__main__":
    main()
