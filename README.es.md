# Laboratorio SIEM con Wazuh — Detección de Ataque de Fuerza Bruta SSH

**Autor:** Agustín Idoyaga Molina
**Fecha:** agosto 2026
**Repositorio:** github.com/cubi20

English version: [README.md](README.md)

---

## 1. Resumen

Monté un entorno SIEM completo con Wazuh en máquinas virtuales para practicar
monitoreo de eventos de seguridad, detección de amenazas y triage de alertas.
Como caso de uso, simulé un ataque de fuerza bruta contra el servicio SSH y
verifiqué cómo Wazuh correlaciona múltiples eventos de baja severidad en alertas
de severidad alta, mapeándolas a MITRE ATT&CK y a controles de cumplimiento.

---

## 2. Arquitectura del laboratorio

| Rol | Sistema | IP (red host-only) | Función |
|---|---|---|---|
| SIEM / Manager | Wazuh OVA 4.14.7 (Amazon Linux) | 192.168.56.10 | Recibe, analiza y clasifica eventos; aloja el dashboard |
| Endpoint / Atacante | Kali Linux 2026.2 | 192.168.56.102 | Agente Wazuh instalado; origen del ataque |

- **Virtualización:** Oracle VirtualBox
- **Red:** cada VM con dos adaptadores — NAT (salida a internet) + host-only
  `192.168.56.0/24` (comunicación aislada entre VMs)
- **Componentes de Wazuh:** indexer (almacenamiento y búsqueda), server/manager
  (análisis con reglas), dashboard (visualización)

En la siguiente captura se ven las dos máquinas del laboratorio en ejecución: a
la izquierda el servidor Wazuh (con su IP estática `192.168.56.10`) y a la
derecha Kali Linux, donde se ejecutó el ataque.

![Laboratorio en ejecución: servidor Wazuh y atacante Kali](Informe_lab_siem/img/02-lab-hydra.png)

---

## 3. Configuración realizada

- Importación de la OVA de Wazuh y ajuste de recursos (8 GB RAM, 4 vCPU,
  controlador gráfico VMSVGA).
- Asignación de IP estática al manager mediante systemd-networkd
  (`/etc/systemd/network/10-eth0.network`).
- Rotación de la contraseña del usuario `admin` del indexer con
  `wazuh-passwords-tool.sh` (buena práctica: no operar con credenciales por
  defecto).
- Despliegue del agente Wazuh en Kali (paquete DEB) apuntando al manager, y
  verificación del servicio `active (running)`.

---

## 4. Simulación del ataque

Desde Kali, ataque de fuerza bruta contra el SSH del manager con Hydra
(herramienta preinstalada en Kali), usando una wordlist reducida:

```bash
hydra -l wazuh-user -P /tmp/pass.txt ssh://192.168.56.10 -t 4
```

Esto generó una ráfaga de intentos de autenticación fallidos en pocos segundos
(ver terminal derecha de la captura de la sección 2).

> Nota: todo se ejecutó contra máquinas propias en un entorno aislado, con fines
> exclusivamente educativos.

---

## 5. Detección y correlación

Wazuh no solo registró cada fallo individual, sino que **correlacionó** el patrón
y escaló la severidad. En la vista de Threat Hunting se observa la cadena
completa: decenas de eventos individuales de nivel 5 que el motor agrupa en
alertas de nivel 8 y, finalmente, de nivel 10.

![Eventos en Threat Hunting mostrando la escalada de nivel 5 a 8 y 10](Informe_lab_siem/img/01-eventos-escalada.png)

| rule.description | rule.id | rule.level | Interpretación |
|---|---|---|---|
| sshd: authentication failed | 5760 | 5 | Fallo de login individual |
| unix_chkpwd: Password check failed | 5557 | 5 | Verificación de contraseña fallida |
| PAM: User login failed | 5503 | 5 | Fallo a nivel PAM |
| syslog: User authentication failure | 2501 | 5 | Fallo de autenticación (syslog) |
| Maximum authentication attempts exceeded | 5758 | 8 | Umbral de intentos superado |
| syslog: User missed the password more than one time | 2502 | 10 | Patrón de fallos repetidos |
| **Multiple authentication failures** | **40111** | **10** | **Ataque de fuerza bruta detectado** |

### Análisis de la regla de correlación (40111)

El detalle de la regla 40111 explica el mecanismo de detección y su valor para
cumplimiento normativo:

![Detalle de la regla 40111: frecuencia, MITRE y compliance](Informe_lab_siem/img/03-regla-40111-correlacion.png)

- **Lógica de correlación:** `Frequency 12` + `Timeframe 160` + `Same_source_ip:
  true` → la regla dispara cuando detecta **12 fallos de autenticación desde la
  misma IP en 160 segundos**. Así es como un SIEM distingue un ataque de fuerza
  bruta de un simple error de tipeo.
- **MITRE ATT&CK:** Técnica **Brute Force**, táctica **Credential Access**.
- **Cumplimiento:** PCI DSS 10.2.4 y 10.2.5, **NIST 800-53 AU.14 y AC.7**, HIPAA
  164.312.b, GDPR, TSC. Esto demuestra cómo una detección técnica satisface
  controles regulatorios concretos.

**Conclusión clave:** el motor de Wazuh toma decenas de eventos aislados de nivel
5 (ruido) y los agrupa en alertas de nivel 8 y 10 (severidad alta), que es
exactamente la señal que un analista de SOC necesita para actuar.

---

## 6. Triage de alertas

Ejercicio de análisis como lo haría un Operador SOC: clasificación, decisión y
justificación.

### Alerta 1 — Multiple authentication failures (rule 40111, nivel 10)
- **Origen:** agente `wazuh-server`, 6/8/2026 10:18
- **Severidad:** Alta (10)
- **Veredicto:** Verdadero positivo
- **Acción:** **Escalar.** Patrón inequívoco de ataque de fuerza bruta SSH
  (12 fallos desde la misma IP en menos de 160 s).
- **Evidencia:** ráfaga de eventos `authentication_failed` correlacionados por el
  motor; mapeo MITRE Brute Force / Credential Access.

### Alerta 2 — Maximum authentication attempts exceeded (rule 5758, nivel 8)
- **Origen:** agente `wazuh-server`, 6/8/2026 10:18
- **Severidad:** Alta (8)
- **Veredicto:** Verdadero positivo
- **Acción:** Investigar / escalar. Confirma que se superó el umbral de intentos
  permitidos por SSH.
- **Evidencia:** repetición del evento en la línea de tiempo del ataque,
  intercalado con los fallos individuales.

### Alerta 3 — sshd: authentication failed (rule 5760, nivel 5)
- **Origen:** agente `wazuh-server`, 6/8/2026 10:18
- **Severidad:** Media-baja (5)
- **Veredicto:** Verdadero positivo, bajo impacto de forma aislada
- **Acción:** No escalar por sí sola; cobra sentido agregada (ver alertas 1 y 2).
- **Evidencia:** un único intento fallido puede ser un error legítimo; su valor
  aparece al analizar el volumen y la frecuencia.

### Alerta 4 — Successful sudo to ROOT / PAM login (nivel 3) — *falso positivo*
- **Origen:** agente `kali-atacante`, actividad previa al ataque
- **Severidad:** Baja (3)
- **Veredicto:** **Falso positivo / actividad legítima.** Corresponde a mi propia
  sesión administrativa (`sudo`) durante la configuración del laboratorio, no a un
  incidente.
- **Acción:** **Cerrar.** Descartar como ruido operativo normal.
- **Evidencia:** el usuario, la hora y el origen coinciden con mi actividad de
  administración documentada.

**Criterio demostrado:** las alertas 40111 y 5758 se **escalan** por ser un ataque
real; los eventos `sudo` de nivel 3 se **cierran** como actividad legítima.
Distinguir una cosa de la otra es el núcleo del trabajo de triage en un SOC.

---

## 7. Aprendizajes

- Diferencia entre **evento** (registro individual) y **alerta correlacionada**
  (patrón con contexto).
- Cómo un SIEM asigna severidad y por qué la correlación por umbral
  (frecuencia + ventana temporal + misma IP) es lo que convierte ruido en señal
  accionable.
- El trabajo de triage: no todo lo que se registra es un incidente; descartar
  falsos positivos es tan importante como escalar los verdaderos.
- Cómo una detección técnica se mapea a MITRE ATT&CK y a controles de cumplimiento
  (PCI DSS, NIST 800-53), conectando la operación con el marco regulatorio.

---

## 8. Próximos pasos

- Sumar File Integrity Monitoring (FIM) y el módulo de detección de
  vulnerabilidades.
- Escribir una regla de correlación personalizada.
- Integrar Sysmon en un endpoint Windows para telemetría más rica.
