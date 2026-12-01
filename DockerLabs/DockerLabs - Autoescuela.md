 
- **Plataforma:** DockerLabs  
- **Dificultad:** Fácil  
- **SOG / Categoría:** [Web / Privilege Escalation / Misconfiguration]  
- **Fecha:** 2026-08-30    
  
---  
  
## 1. Resumen Ejecutivo  
Breve descripción de la máquina y los vectores principales utilizados para la explotación y escalada de privilegios.  
  
---  
  
## 2. Reconocimiento 
  
### Escaneo de Puertos  
```bash  
nmap -p- --open -sS --min-rate 5000 -n -Pn <IP_OBJETIVO> -oN nmap_ports  
nmap -sCV -p<PUERTOS_ABIERTOS> <IP_OBJETIVO> -oN nmap_services  
```  
  
**Puertos abiertos detectados:**  
- `80/tcp` - HTTP (Apache / Nginx)  
- `22/tcp` - SSH (OpenSSH)  
  
### Enumeración Web  
Descubrimiento de rutas mediante `gobuster` / `ffuf`:  
```bash  
gobuster dir -u http://<IP_OBJETIVO>/ -w /usr/share/wordlists/dirbuster/directory-list-2.0-medium.txt  
```  
  
---  
  
## 3. Explotación  
  
### Vulnerabilidad Identificada  
Explicación detallada de la vulnerabilidad encontrada (ej. LFI, SQLi, Remote Code Execution).  
  
### Ejecución del Exploit  
Pasos y comandos para obtener acceso inicial:  
```bash  
# Comando usado para la Reverse Shell  
nc -nlvp 4444  
```  
  
---  
  
## 4. Escalada de Privilegios  
  
### Enumeración Interna  
Comandos ejecutados dentro de la máquina para detectar vectores de escalada:  
```bash  
sudo -l  
find / -perm -4000 2>/dev/null  
```  
  
### Obtención de Root  
Paso a paso para elevar privilegios hasta el usuario `root`.  
  
---  
  
## 5. Conclusión y Mitigación  
- **Fallo principal:** Parámetros sin sanitizar / Permisos `sudo` mal configurados.  
- **Medida correctiva:** Implementar el principio de menor privilegio y actualizar servicios.**