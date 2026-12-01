 
- **Plataforma:** DockerLabs  
- **Dificultad:** Muy Fácil  
- **SOG / Categoría:** Web / Information Disclosure / SSH Brute Force / Sudo Misconfiguration
- **Fecha:** 2026-08-29  
  
---  
  
## 1. Resumen Ejecutivo  
La máquina "Trust" presenta una vulnerabilidad inicial de exposición de información en un servidor web a través de un archivo oculto (`secret.php`), el cual revela un nombre de usuario válido en el sistema. El acceso inicial se logra realizando un ataque de fuerza bruta contra el servicio SSH utilizando este usuario. Finalmente, la escalada de privilegios a `root` se consigue explotando una mala configuración en el archivo `sudoers`, la cual permite ejecutar el editor de texto `vim` con máximos privilegios, facilitando el escape a una consola interactiva del sistema operativo.
  
---  
  
## 2. Reconocimiento (Reconnaissance)  
  
### Escaneo de Puertos (Nmap)  
```bash  
nmap -p- --open -sS --min-rate 5000 -n -Pn 172.17.0.2 -oN nmap_ports  
nmap -sCV -p22,80 172.17.0.2 -oN nmap_services  
```  

![](DockerLabs/_adjuntos/Pasted%20image%2020260829200555.png)

**Puertos abiertos detectados:**  
- `80/tcp` - HTTP (PHP cli server 5.5 or later)  
- `22/tcp` - SSH (OpenSSH 9.2.1p)  

### Enumeración Web  
Descubrimiento de rutas mediante `ffuf` aplicando un filtro por tamaño (`-fs 10701`) para evadir los falsos positivos:
```bash  
ffuf -u http://172.17.0.2/FUZZ -w /usr/share/wordlists/dirb/common.txt -e .php,.txt,.html -fs 10701
```  
![](DockerLabs/_adjuntos/Pasted%20image%2020260829203609.png)

---

## 3. Explotación

### Vulnerabilidad Identificada    
Fuga de información combinada con el uso de credenciales débiles. La inspección del archivo `/secret.php` reveló el mensaje "Hola Mario, esta web no se puede hackear", lo que nos proporcionó el nombre de usuario válido `mario` para intentar acceder al sistema por el puerto 22.


  ![](DockerLabs/_adjuntos/Pasted%20image%2020260829203821.png)
### Ejecución del Exploit  
Con el usuario válido identificado, procedimos a realizar un ataque de fuerza bruta contra el servicio SSH utilizando la herramienta `hydra` y el diccionario estándar `rockyou.txt`.

```bash
hydra -l mario -P /usr/share/wordlists/rockyou.txt ssh://172.17.0.2  
```  
  
  Se obtuvo con éxito la contraseña: `chocolate`.
  ![](DockerLabs/_adjuntos/Pasted%20image%2020260829203929.png)

---
## 4. Escalada de Privilegios  
### Enumeración Interna  
Una vez dentro del sistema vía SSH, verificamos los permisos del usuario `mario` a nivel de administrador:
```bash  
sudo -l  
```  
  
  El resultado indicó que el usuario mario tiene permisos para ejecutar el binario /usr/bin/vim como cualquier usuario (ALL) sin necesidad de proporcionar contraseña de administrador.
  ![](DockerLabs/_adjuntos/Pasted%20image%2020260830130958.png)
  
  ---
### Obtención de Root  
Para elevar privilegios, abusamos de los permisos excesivos sobre vim. Consultando la documentación de GTFOBins, utilizamos el parámetro de ejecución automática de comandos internos de Vim para lanzar una Shell interactiva (sh) a través del editor ejecutado como administrador.

![](DockerLabs/_adjuntos/Pasted%20image%2020260830130822.png)

```bash
sudo vim -c ':!sh'
```

Al heredar los privilegios del proceso padre (Vim con sudo), la terminal obtenida otorga acceso total al sistema como usuario root.


---  
 
## 5. Conclusión y Mitigación  

**Fallo principal:** Presencia de archivos de prueba expuestos públicamente revelando información de usuarios, uso de contraseñas fácilmente descifrables y asignación excesiva de permisos sudo sobre binarios interactivos.

**Medida correctiva:**
1. Eliminar archivos redundantes o de prueba (secret.php) del entorno de producción.
2. Implementar políticas de contraseñas robustas para todos los servicios de autenticación remota.
3. Aplicar el Principio del Menor Privilegio (PoLP). Si un usuario necesita usar vim con sudo, debe configurarse el parámetro NOEXEC en el archivo /etc/sudoers para evitar que pueda abrir terminales secundarias desde el editor.
