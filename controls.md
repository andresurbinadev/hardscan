# Controles v1

Fuente: CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0

| # | ID CIS | Control | Sección |
|---|--------|---------|---------|
| 1 | 3.3.1.8 | net.ipv4.conf.all.accept_redirects = 0 | Network |
| 2 | 4.1.2 | Servicio ufw habilitado y activo | Firewall |
| 3 | 5.1.1 | Permisos de /etc/ssh/sshd_config | Access Control |
| 4 | 5.1.8 | sshd DisableForwarding = yes | Access Control |
| 5 | 5.1.16 | sshd MaxAuthTries <= 4 | Access Control |
| 6 | 5.1.20 | sshd PermitRootLogin = no | Access Control |
| 7 | 5.4.1.1 | PASS_MAX_DAYS <= 365 | Access Control |
| 8 | 5.4.3.3 | umask por defecto 027 | Access Control |
| 9 | 6.2.1.1 | auditd instalado | Logging and Auditing |
| 10 | 7.1.5 | Permisos de /etc/shadow | System Maintenance |

---

## 1. 3.3.1.8 - Ensure net.ipv4.conf.all.accept_redirects is configured

- **Por qué:** aceptar redirecciones ICMP permite a un atacante alterar las rutas del sistema.
- **Auditoría:** `sysctl net.ipv4.conf.all.accept_redirects`
- **Esperado:** `net.ipv4.conf.all.accept_redirects = 0`, y además persistido en un archivo de `/etc/sysctl.d/`
- **Arreglo:** añadir `net.ipv4.conf.all.accept_redirects = 0` a un archivo en `/etc/sysctl.d/` y recargar con `sysctl --system`

## 2. 4.1.2 - Ensure ufw service is configured

- **Por qué:** sin firewall, cualquier puerto abierto queda expuesto.
- **Auditoría:** `systemctl is-enabled ufw.service`, `systemctl is-active ufw.service`, `ufw status`
- **Esperado:** `enabled`, `active`, `Status: active`
- **Por defecto:** inactivo
- **Arreglo:** `systemctl unmask ufw.service`, `systemctl --now enable ufw.service`, `ufw enable`

## 3. 5.1.1 - Ensure access to /etc/ssh/sshd_config is configured

- **Por qué:** si otros usuarios pueden leer o escribir la config de SSH, pueden debilitarla.
- **Auditoría:** `stat -Lc '%#a %U %G' /etc/ssh/sshd_config` (y lo mismo para cada `.conf` en `/etc/ssh/sshd_config.d/`)
- **Esperado:** modo `0600` o más restrictivo, owner `root`, grupo `root`
- **Arreglo:** `chmod u-x,og-rwx` y `chown root:root` sobre cada archivo

## 4. 5.1.8 - Ensure sshd DisableForwarding is enabled

- **Por qué:** el forwarding (X11, TCP, agente) permite usar el servidor como túnel.
- **Auditoría:** `sshd -T | grep disableforwarding`
- **Esperado:** `disableforwarding yes`
- **Arreglo:** `DisableForwarding yes` en un `.conf` de `/etc/ssh/sshd_config.d/`

## 5. 5.1.16 - Ensure sshd MaxAuthTries is configured

- **Por qué:** limitar los intentos por conexión reduce los ataques de fuerza bruta.
- **Auditoría:** `sshd -T | grep maxauthtries`
- **Esperado:** 4 o menos
- **Por defecto:** 6
- **Arreglo:** `MaxAuthTries 4` en un `.conf` de `/etc/ssh/sshd_config.d/`

## 6. 5.1.20 - Ensure sshd PermitRootLogin is disabled

- **Por qué:** root es el objetivo número uno de la fuerza bruta, y entrar directamente como root elimina la trazabilidad.
- **Auditoría:** `sshd -T | grep permitrootlogin`
- **Esperado:** `permitrootlogin no`
- **Por defecto:** `without-password`
- **Arreglo:** `PermitRootLogin no` en un `.conf` de `/etc/ssh/sshd_config.d/`

## 7. 5.4.1.1 - Ensure password expiration is configured

- **Por qué:** limita el tiempo que una contraseña robada sigue siendo útil.
- **Auditoría:** `grep -Pi '^\h*PASS_MAX_DAYS\h+\d+\b' /etc/login.defs`, y revisar el campo 5 de `/etc/shadow` para usuarios con contraseña
- **Esperado:** `PASS_MAX_DAYS` entre 1 y 365, también en cada usuario
- **Por defecto:** 99999
- **Arreglo:** `PASS_MAX_DAYS 365` en `/etc/login.defs` y `chage --maxdays 365 <usuario>`
- **Cuidado:** si el usuario no tiene fecha de último cambio, aplicarlo puede expirar la contraseña de inmediato

## 8. 5.4.3.3 - Ensure default user umask is configured

- **Por qué:** con umask 022, los archivos nuevos quedan legibles para cualquier usuario.
- **Auditoría:** `grep -Psi '^\h*umask\b' /etc/profile.d/*.sh` y `grep -Psi '^\h*UMASK\b' /etc/login.defs`
- **Esperado:** `027` o más restrictivo
- **Por defecto:** `UMASK 022`
- **Arreglo:** `umask 027` en un `.sh` de `/etc/profile.d/` y `UMASK 027` en `/etc/login.defs`

## 9. 6.2.1.1 - Ensure auditd packages are installed

- **Por qué:** sin auditd no hay registro detallado de lo que pasa en el sistema; sin eso no hay investigación forense.
- **Auditoría:** `dpkg-query -s auditd` y `dpkg-query -s audispd-plugins`
- **Esperado:** ambos instalados
- **Arreglo:** `apt install auditd audispd-plugins`

## 10. 7.1.5 - Ensure access to /etc/shadow is configured

- **Por qué:** `/etc/shadow` guarda los hashes de las contraseñas; si se pueden leer, se pueden crackear offline.
- **Auditoría:** `stat -Lc '%#a %U %G' /etc/shadow`
- **Esperado:** modo `0640` o más restrictivo, owner `root`, grupo `root` o `shadow`
- **Por defecto:** `0640 root shadow` (debería pasar: sirve para comprobar que tu herramienta también detecta PASS)
- **Arreglo:** `chown root:shadow /etc/shadow` y `chmod u-x,g-wx,o-rwx /etc/shadow`
