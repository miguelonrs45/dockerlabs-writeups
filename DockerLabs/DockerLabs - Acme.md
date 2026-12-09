- **Plataforma:** DockerLabs
- **Dificultad:** Muy Fácil
- **SOG / Categoría:** Information Disclosure / SSH Misconfiguration / SUID Privilege Escalation
- **Fecha:** 2026-12-09

---

## 1. Resumen Ejecutivo

**Acme** es una máquina Linux de dificultad muy fácil en DockerLabs centrada en fallos de configuración y exposición de información previa a la autenticación. Durante el reconocimiento web se localiza el archivo `/migration_notes.txt` a través de `robots.txt` junto con un aviso en `index.html` que redirige hacia el servicio SSH. Al iniciar una conexión en el puerto `22`, el *banner* previo a la autenticación expone directamente las credenciales temporales de mantenimiento (`usuario` / `P@ssw0rd2026_CTF!`), permitiendo obtener acceso inicial al sistema. Finalmente, la escalada de privilegios a `root` se consigue abusando del bit **SUID** asignado de forma anómala al intérprete `/usr/bin/bash` mediante la bandera `-p`.

---

## 2. Reconocimiento

### Escaneo de Puertos

Barrido inicial de todos los puertos TCP activos y posterior enumeración de versiones y scripts por defecto sobre los servicios detectados:

```bash
nmap -p- --open -sS --min-rate 5000 -n -Pn 172.17.0.2 -oN nmap_ports
nmap -sCV -p22,80 172.17.0.2 -oN nmap_services
```

**Puertos abiertos detectados:**
- `22/tcp` - SSH (`OpenSSH 8.9p1 Ubuntu 3ubuntu0.16`)
- `80/tcp` - HTTP (`Apache httpd 2.4.52 ((Ubuntu))`) — Título: *ACME Corporation - Portal en Mantenimiento* | Entrada en `robots.txt`: `/migration_notes.txt`

![](_adjuntos/nmap-PuertosYServiciosAbiertos.png)

### Enumeración Web

Descubrimiento de rutas y ficheros mediante `gobuster` aplicando extensiones habituales (`php`, `html`, `txt`):

```bash
gobuster dir -u http://172.17.0.2/ -w /usr/share/wordlists/dirb/common.txt -x php,html,txt -t 40
```

La enumeración confirma únicamente los recursos `index.html` (`200 OK`) y `robots.txt` (`200 OK`). Al inspeccionar el contenido de `robots.txt`, `/migration_notes.txt` e `index.html` mediante `curl`:

```bash
curl -s http://172.17.0.2/robots.txt
curl -s http://172.17.0.2/migration_notes.txt
curl -s http://172.17.0.2/index.html
```

Tanto el memorando `/migration_notes.txt` como el portal de mantenimiento en `index.html` indican que la administración se canaliza por el puerto `22` y que al conectar por SSH con cualquier nombre de usuario el servidor emite un *banner* con las instrucciones del nodo.

![](_adjuntos/DockerLabs-Acme-gobuster.png)

![](_adjuntos/DockerLabs-Acme-curl-migration_notes.png)

![](_adjuntos/DockerLabs-Acme-index.png)

---

## 3. Explotación

### Vulnerabilidad Identificada

**Exposición de información sensible (*Information Disclosure*) por mala configuración de OpenSSH:** El servidor SSH tiene configurada la directiva `Banner` (habitualmente apuntando a `/etc/issue.net`) con un mensaje informativo que incluye credenciales reales en texto claro. Dado que OpenSSH envía este *banner* durante la negociación previa a la autenticación (*Pre-Auth*), cualquier cliente puede leerlo sin disponer de usuario ni contraseña previos.

### Ejecución del Exploit

1. **Lectura del banner SSH:** Al reutilizar la dirección IP `172.17.0.2` entre distintos contenedores de DockerLabs, se elimina primero la huella antigua almacenada en `known_hosts` y se lanza una conexión de prueba con un usuario arbitrario (`test`):

```bash
ssh-keygen -f '/home/miguel/.ssh/known_hosts' -R '172.17.0.2'
ssh test@172.17.0.2
```

El servidor devuelve antes de solicitar contraseña las credenciales temporales asignadas:
- **Usuario:** `usuario`
- **Password:** `P@ssw0rd2026_CTF!`

2. **Acceso inicial y captura de la flag de usuario:** Con las credenciales obtenidas, se establece sesión interactiva vía SSH y se lee `user.txt` en el directorio personal `/home/usuario`:

```bash
ssh usuario@172.17.0.2
cat user.txt
# FLAG{nmap_recon_ssh_foothold_7a9f24e1}
```

![](_adjuntos/DockerLabs-Acme-SSHVictima.png)

![](_adjuntos/DockerLabs-Acme-PrimeraBandera.png)

---

## 4. Escalada de Privilegios

### Enumeración Interna

Una vez dentro del contenedor como `usuario` (`uid=1000`), se auditan grupos, reglas de `sudo`, permisos especiales SUID y *Linux Capabilities*:

```bash
id
sudo -l
find / -perm -4000 2>/dev/null
getcap -r / 2>/dev/null
ls -la /usr/bin/bash /usr/bin/dash
```

- **`sudo -l` y `getcap`:** El usuario no tiene permisos en `/etc/sudoers` ni existen binarios con *capabilities* asignadas.
- **Binarios SUID (`-perm -4000`):** Entre los ejecutables estándar del sistema aparecen dos intérpretes de comandos con el bit SUID activo y propiedad de `root`:
  - `-rwsr-xr-x 1 root root 1396520 Mar 14  2024 /usr/bin/bash`
  - `-rwsr-xr-x 1 root root  125688 Mar 23  2022 /usr/bin/dash`

![](_adjuntos/DockerLabs-Acme-EnumeracionDePrivilegios.png)

### Obtención de Root

Cuando se ejecuta un binario con bit SUID propiedad de `root`, el kernel mantiene el **UID real (`ruid=1000`)** pero eleva el **UID efectivo (`euid=0`)**. Por seguridad, intérpretes como `bash` o `dash` restablecen automáticamente el `euid` al valor del `ruid` al iniciarse si detectan que son distintos, salvo que se invoquen con la opción **`-p`** (*privileged mode*).

Ejecutando `/usr/bin/bash -p` se conservan los privilegios efectivos de superusuario (`euid=0(root)`), permitiendo acceder a `/root` y capturar la flag final:

```bash
/usr/bin/bash -p
id && whoami
ls -la /root && cat /root/root.txt
# FLAG{wp2shell_cve_2026_63030_core_rce_root_99d10c8b}
```

*(Nota: El archivo `/root/patch_wp_vulnerable.php` encontrado al listar `/root` es un artefacto residual de construcción de la imagen Docker base; Apache sirve únicamente `/var/www/html/index.html` y no interviene en la resolución de esta máquina).*

![](_adjuntos/DockerLabs-Acme-ElevacionARoot.png)

![](_adjuntos/DockerLabs-Acme-FlagRoot.png)

---

## 5. Conclusión y Mitigación

- **Fallo principal:** Exposición de credenciales en texto claro en archivos web (`robots.txt` / `migration_notes.txt`) y en el *banner* previo a la autenticación de OpenSSH, sumado a la asignación indebida del bit SUID en intérpretes del sistema (`/usr/bin/bash` y `/usr/bin/dash`).
- **Medidas correctivas:**
  1. **Eliminar credenciales en banners y ficheros públicos:** Retirar cualquier credencial o información operativa sensible de `/etc/issue.net` (directiva `Banner` en `/etc/ssh/sshd_config`) y eliminar notas internas del directorio raíz del servidor web.
  2. **Aplicar el Principio de Menor Privilegio (PoLP):** Eliminar el bit SUID de los intérpretes de comandos ejecutando `chmod u-s /usr/bin/bash /usr/bin/dash` y auditar periódicamente los binarios con permisos `4000` en el sistema.