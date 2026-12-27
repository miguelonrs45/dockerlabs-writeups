- **Plataforma:** TryHackMe
- **Dificultad:** Fácil
- **SO / Categoría:** SMBv1 / Remote Code Execution (MS17-010) / Post-Explotación Windows
- **Fecha:** 2026-12-24

---

## 1. Resumen Ejecutivo

**Blue** es una máquina Windows de dificultad fácil en TryHackMe centrada en la exposición de un servidor **Windows Server 2012 R2 x64** (`Version 6.3.9600`) sin parchear con el protocolo heredado **SMBv1** habilitado en el puerto `445/tcp`. Durante la enumeración se confirma la vulnerabilidad crítica **MS17-010** (`CVE-2017-0143` – `CVE-2017-0148`), cuyo fallo en el controlador de kernel `srv.sys` permite ejecución remota de código con privilegios máximos (`NT AUTHORITY\SYSTEM`). Tras documentar el acceso inicial con una shell básica, la sesión se actualiza a **Meterpreter** mediante el método de respaldo `VBS`, se migra a un proceso estable del sistema (`spoolsv.exe`, PID `2308`) y se realiza la auditoría local de hashes SAM y captura de las *flags* del laboratorio.

---

## 2. Reconocimiento

### Escaneo de Puertos

Barrido inicial en dos fases de todos los puertos TCP activos y posterior enumeración de versiones y scripts por defecto sobre los puertos detectados:

```bash
sudo nmap -p- --open -sS --max-retries 2 --min-rate 2000 -n -Pn 10.129.178.212 -oA nmap/nmap_ports

ports=$(grep -oP '\d+(?=/open)' nmap/nmap_ports.gnmap | paste -sd,)
echo "Puertos detectados: $ports"
[ -n "$ports" ] && sudo nmap -p "$ports" -sCV -n -Pn 10.129.178.212 -oN nmap/nmap_services
```

**Puertos abiertos detectados (13 puertos TCP):**

- `135/tcp` — `msrpc` (`Microsoft Windows RPC`)
- `139/tcp` — `netbios-ssn` (`Microsoft Windows netbios-ssn`)
- `445/tcp` — `microsoft-ds` (`Windows Server 2012 R2 Datacenter 9600 microsoft-ds`)
- `3389/tcp` — `ms-wbt-server` (`Microsoft Terminal Service` — RDP)
- `5985/tcp` — `http` (`Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)`, `Not Found`)
- `47001/tcp` — `http` (`Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)`, `Not Found`)
- `49152/tcp` — `msrpc` (`Microsoft Windows RPC`)
- `49153/tcp` — `msrpc` (`Microsoft Windows RPC`)
- `49154/tcp` — `msrpc` (`Microsoft Windows RPC`)
- `49155/tcp` — `msrpc` (`Microsoft Windows RPC`)
- `49171/tcp` — `msrpc` (`Microsoft Windows RPC`)
- `49172/tcp` — `msrpc` (`Microsoft Windows RPC`)
- `49199/tcp` — `msrpc` (`Microsoft Windows RPC`)

**Información adicional destacada de `nmap/nmap_services`:**

- **SO:** `Windows Server 2012 R2 Datacenter 9600 (6.3)`
- **Equipo / Grupo de trabajo:** `WIN-J06REVNMMMP` (`WORKGROUP`)
- **Firma SMB (`smb2-security-mode` / `smb-security-mode`):** `3.0.2` con firma habilitada pero **no obligatoria** (*enabled but not required*); SMBv1 con firma **deshabilitada** (*disabled (dangerous, but default)*) y autenticación `challenge_response: supported` con credencial en blanco (`account_used: <blank>`).

![Escaneo completo de puertos TCP abiertos con Nmap](_adjuntos/MaquinaBlue-NmapPuertos.png)

![Enumeración de servicios y versiones con Nmap](_adjuntos/MaquinaBlue-NmapServicios.png)

### Enumeración SMB

Comprobación del servicio SMB en `445/tcp` y validación de dialectos negociados y del estado frente al boletín MS17-010:

![Comprobación inicial de acceso SMB](_adjuntos/MaquinaBlue-SMBLogin.png)

![Revisión de scripts NSE disponibles para SMB](_adjuntos/MaquinaBlue-Script.png)

![Salida de enumeración de scripts SMB](_adjuntos/MaquinaBlue-ScriptSMB.png)

```bash
sudo nmap -p 445 --script=smb-protocols,smb-vuln-ms17-010 -n -Pn 10.129.178.212 -oN nmap/nmap_smb
```

**Hallazgos clave en `nmap/nmap_smb`:**

| Script | Resultado observado | Interpretación técnica |
| :--- | :--- | :--- |
| `smb-protocols` | `NT LM 0.12 (SMBv1) [dangerous, but default]`, `2.0.2`, `2.1`, `3.0`, `3.0.2` | Confirma **SMBv1 activo** y sitúa el sistema en Windows Server 2012 R2 (sin soporte de `3.1.1`, propio de Server 2016+). |
| `smb-vuln-ms17-010` | `State: VULNERABLE` · `CVE-2017-0143` · `Risk factor: HIGH` | Indica servidor SMBv1 sin el parche de seguridad MS17-010 publicado el 14 de marzo de 2017. |

![Confirmación de SMBv1 y vulnerabilidad MS17-010](_adjuntos/MaquinaBlue-SMBv1.png)

---

## 3. Explotación

### Vulnerabilidad Identificada

- **Boletín / Familia:** Microsoft **MS17-010** (divulgado el **2017-03-14**), que agrupa `CVE-2017-0143` a `CVE-2017-0148` (Nmap etiqueta el hallazgo de forma genérica como `CVE-2017-0143`; *EternalBlue* suele vincularse específicamente a `CVE-2017-0144`, con puntuación **CVSS v3.1 de 8.8 HIGH**, vector `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`, incluido en el catálogo **KEV**).
- **Causa raíz técnica:** corrupción de memoria / desbordamiento de búfer en el kernel de Windows dentro del controlador SMBv1 (`srv.sys`, funciones `Srv!SrvOs2FeaToNt` y `Srv!SrvOs2FeaListSizeToNt`, por un error de cálculo al convertir un `DWORD` en un `WORD`). Permite **ejecución remota de código (RCE)** sin interacción del usuario.
- **Factores de entorno observados:** equipo aislado en `WORKGROUP` (lo que limita el radio de impacto lateral frente a un dominio AD) ejecutando Windows Server 2012 R2 (`6.3.9600`, `x64`), alcanzado desde la interfaz VPN `tun0` (`192.168.171.107/18`) hacia `10.129.178.212`.

### Selección de Módulo, Acceso Inicial y Conversión de Sesión

1. **Triaje de módulos en Metasploit:** la búsqueda por `CVE-2017-0143` devolvió cinco módulos relevantes del boletín MS17-010:
   - `auxiliary/scanner/smb/smb_ms17_010` (`#24`): verificación segura de ausencia de parche e implante *DoublePulsar* sin arriesgar caída del kernel.
   - `exploit/windows/smb/ms17_010_eternalblue` (`#0`): módulo principal seleccionado (`Arch: x64`, `Privileged: Yes`, `Rank: Average`, `Check supported: Yes`, *target* `Automatic Target` que cubre Windows Server 2012).
   - `exploit/windows/smb/smb_doublepulsar_rce` (`#27`): descartado pese a su `Rank: great` porque requiere un implante *DoublePulsar* previamente instalado en el objetivo.
   - *Alternativas listadas:* `exploit/windows/smb/ms17_010_psexec` (`#10`) y `auxiliary/admin/smb/ms17_010_command` (`#19`).

![Búsqueda de módulos MS17-010 en Metasploit](_adjuntos/MaquinaBlue-MsfSearch.png)

![Ficha informativa del módulo ms17_010_eternalblue](_adjuntos/MaquinaBlue-MsfModulo0.png)

2. **Parámetros y sesión inicial:** se configuró únicamente la dirección remota (`RHOSTS` = `10.129.178.212`, puerto `445/tcp` por defecto) y el extremo local en la VPN (`LHOST` = `192.168.171.107` en `tun0`, puerto `4444`). El módulo abrió la **sesión `1`** (`shell x64/windows`, conexión `192.168.171.107:4444 -> 10.129.178.212:49396`, *banner* `Microsoft Windows [Version 6.3.9600]`), donde la comprobación de identidad devolvió `nt authority\system`.

![Configuración del módulo en Metasploit](_adjuntos/MaquinaBlue-Configuracion.png)

3. **Conversión a Meterpreter y diagnóstico de transferencia:** usando el módulo de post-explotación `post/multi/manage/shell_to_meterpreter` sobre `SESSION = 1` (con puertos independientes —`4433` en el primer intento y `4445` en el segundo— para no colisionar con el `4444` de la sesión `1`):
   - **Primer intento (`LPORT = 4433`, `WIN_TRANSFER = POWERSHELL`):** el comando PowerShell codificado (`4682` bytes) finalizó sin errores visibles en consola, pero el oyente agotó el tiempo de espera (`HANDLE_TIMEOUT = 30 s`) sin recibir conexión de vuelta.
   - **Segundo intento (`LPORT = 4445`, `VERBOSE = true`, `WIN_TRANSFER = VBS`):** la transferencia `VBS [fallback]` completó el **100.00%** (`12751/12751 bytes`), envió la etapa (`262335 bytes`) y abrió la **sesión `2`** (`meterpreter x64/windows`, `192.168.171.107:4445 -> 10.129.178.212:49673`, registrada el `2026-12-24 16:49:20 +0100`).

![Selección y opciones del módulo shell_to_meterpreter](_adjuntos/MaquinaBlue-Modulo.png)

![Ejecución exitosa de conversión con método VBS fallback](_adjuntos/MaquinaBlue-RunMeterpleter.png)

![Interacción con la sesión Meterpreter](_adjuntos/MaquinaBlue-Meterpleter.png)

---

## 4. Escalada de Privilegios

### Enumeración Interna

En sistemas Windows el nivel máximo de privilegio local equivalente a `root` es **`NT AUTHORITY\SYSTEM`**. Dado que MS17-010 se materializa en el controlador de kernel `srv.sys`, la sesión ya entró elevada:

- **`getuid`:** `Server username: NT AUTHORITY\SYSTEM`.
- **`getsystem`:** `[-] Already running as SYSTEM` (no requiere técnica adicional de escalada).

La enumeración de procesos (`ps`) reveló el contexto operativo y dos **indicadores de compromiso (IoCs)** relevantes desde perspectiva defensiva (*Blue Team*):

| PID | PPID | Proceso | Ruta / Detalles | Rol en el laboratorio |
| :--- | :--- | :--- | :--- | :--- |
| `548` | `1144` | `GnzKs.exe` | `C:\Windows\TEMP\GnzKs.exe` · `x64` · `Session 0` · `SYSTEM` | Proceso temporal creado por el cargador `VBS` donde nació la sesión `2` (padre `1144` ya terminado). |
| `3000` / `3012` | `2308` / `3000` | `cmd.exe` / `conhost.exe` | `C:\Windows\System32\` · `x64` · `Session 0` · `SYSTEM` | Consola de la sesión `1` nacida bajo `spoolsv.exe` (relación padre-hijo anómala). |
| `2308` | `488` | **`spoolsv.exe`** | `C:\Windows\System32\spoolsv.exe` · `x64` · `Session 0` · `SYSTEM` | **Destino elegido para migración**: servicio estable, misma arquitectura (`x64`) y privilegios `SYSTEM`. |

**Criterio de descarte de otros procesos candidatos:**

- `lsass.exe` (`PID 504`) y `winlogon.exe` (`PID 428`): críticos para autenticación y sesión interactiva; un fallo al inyectarse provoca reinicio inmediato del equipo.
- `LogonUI.exe` (`PID 696`): proceso gráfico efímero en `Session 1` que termina al cambiar el estado de pantalla.
- `msdtc.exe` (`PID 2336`): corre como `NT AUTHORITY\NETWORK SERVICE` (habría degradado privilegios).
- `amazon-ssm-agent.exe` (`PID 292`) / `ssm-agent-worker.exe` (`PID 1848`): agente de gestión de infraestructura AWS del propio laboratorio.

### Migración, Obtención de SYSTEM y Auditoría de Credenciales

1. **Estabilización mediante migración:** la sesión Meterpreter se trasladó desde el ejecutable temporal `GnzKs.exe` (`PID 548`) hacia el servicio del sistema `spoolsv.exe` (`PID 2308`), manteniendo `NT AUTHORITY\SYSTEM` confirmado tras verificar PID e identidad.

![Verificación de privilegios SYSTEM y migración a spoolsv.exe (PID 2308)](_adjuntos/MaquinaBlue-EscaladaYMigracion.png)

2. **Extracción local de hashes SAM:** con privilegios `SYSTEM`, se consultó la base de datos local de cuentas (SAM) distinguiendo las cuentas integradas de Windows (RID bajos como `500`/`501`) frente a la cuenta local creada por el usuario (RID ≥ `1000`), así como el relleno vacío estándar del campo LM (`aad3b435b51404eeaad3b435b51404ee`) frente al **hash NT** real.

**Usuario no predeterminado, RID y captura SAM**

   - **Usuario no predeterminado:** `Jon`
   - **RID:** `1002`
	![Volcado de hashes locales de la base SAM](_adjuntos/MaquinaBlue-HashUser.png)

3. **Evaluación offline de contraseña:** el hash NT de la cuenta no predeterminada se analizó de forma local (offline) mediante ataque de diccionario para evaluar la robustez de la credencial.
   - **Resultado:** contraseña recuperada con **John the Ripper** → `alqfna22`.

![Análisis offline del hash NT de la cuenta no predeterminada](_adjuntos/MaquinaBlue-DescifradoContraseña.png)

4. **Verificación de *flags* de la sala:**
   - **Flag 1:** `flag{access_the_machine}`
   - **Flag 2:** `flag{sam_database_elevated_access}`
   - **Flag 3:** `flag{admin_documents_can_be_valuable}`

![Captura de las flags del laboratorio Blue](_adjuntos/MaquinaBlue-Flags.png)

### Síntesis del Vector de Ataque

| # | Fase | Técnica / Hallazgo | Resultado |
| :--- | :--- | :--- | :--- |
| 1 | Reconocimiento | Nmap en dos fases + `smb-protocols` / `smb-vuln-ms17-010` | `445/tcp` con SMBv1 activo, **VULNERABLE** a MS17-010 (`6.3.9600`) |
| 2 | Acceso inicial | `ms17_010_eternalblue` sobre `srv.sys` (`SMBv1`) | Sesión `1` (`shell x64/windows`) como `NT AUTHORITY\SYSTEM` |
| 3 | Conversión de sesión | `shell_to_meterpreter` (`WIN_TRANSFER = VBS [fallback]`) | Sesión `2` (`meterpreter x64/windows`, puerto `4445`) |
| 4 | Estabilidad / Post | Migración de `PID 548` (`GnzKs.exe`) → `PID 2308` (`spoolsv.exe`) | Sesión estable en servicio del sistema manteniendo `SYSTEM` |
| 5 | Credenciales y cierre | Auditoría SAM local (`hashdump`) y evaluación offline | Cuenta no predeterminada identificada y *flags* registradas |

---

## 5. Conclusión y Mitigación

- **Fallo principal:** Ejecución de **Windows Server 2012 R2** sin parches frente a **MS17-010** con **SMBv1** habilitado y expuesto en `445/tcp`. La firma SMB y la desactivación del acceso anónimo por sí solas **no detienen** MS17-010, ya que el fallo reside en el parseo de paquetes en el controlador de kernel `srv.sys`.
- **Medidas correctivas (por orden de impacto):**
  1. **Deshabilitar SMBv1:** el servidor ya negocia SMB `2.0.2`, `2.1`, `3.0` y `3.0.2`. Desactivar el dialecto heredado elimina directamente la superficie expuesta de MS17-010 y cierra cualquier otro fallo asociado a SMBv1.
  2. **Aplicar el parche oficial MS17-010:** en Windows Server 2012 R2 las actualizaciones de marzo de 2017 fueron **KB4012213** (*Security Only*) y **KB4012216** (*Monthly Rollup*); se valida comprobando la instalación de hotfixes o la versión de `srv.sys`.
  3. **Migrar del sistema operativo obsoleto:** Windows Server 2012 R2 finalizó su soporte extendido el **10 de octubre de 2023** y el programa de Actualizaciones de Seguridad Extendidas (**ESU**, año 3) concluyó definitivamente el **13 de octubre de 2026**, por lo que ya no recibe parches de seguridad de Microsoft. Debe planificarse la migración o reconstrucción sobre una versión soportada (p. ej., Windows Server 2025).
  4. **Segmentación de red y endurecimiento:** restringir el acceso a `445/tcp` mediante cortafuegos y VLANs (nunca exponer SMB a redes no confiables) y reforzar las políticas de complejidad de contraseñas locales para evitar su recuperación rápida ante accesos privilegiados.
  5. **Detección (*Blue Team*):** monitorizar mediante Sysmon / EDR anomalías como ejecutables temporales sin padre activo en `C:\Windows\TEMP\` (`GnzKs.exe`), shells `cmd.exe` nacidas de servicios como `spoolsv.exe` y lecturas no autorizadas del registro SAM.