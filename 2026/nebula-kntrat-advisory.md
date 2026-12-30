# Threat Advisory: Campaña NEBULA — Supply Chain Attack vía npm distribuyendo KNTRAT

> **Fecha del incidente:** Finales de septiembre de 2026
>
> **Vector inicial:** Compromiso de cadena de suministro (Registro público npm)
>
> **Payload final:** KNTRAT (build modificada sin DLLs / IAT vacía)
>
> **Fuente de referencia:** CloudSEK GTI
>
> **Tipo de documento:** Resumen de Inteligencia de Amenazas (CTI Brief)

## 1. Resumen Ejecutivo

La campaña **NEBULA** representa una evolución en los ataques a la cadena de suministro de software (*supply chain*). En lugar de depender de vectores tradicionales como el *phishing*, los actores de amenazas publicaron **siete paquetes maliciosos en npm** camuflados como un SDK de Inteligencia Artificial funcional (**NebulaAI**).

El objetivo final de la intrusión es desplegar una variante modificada de **KNTRAT**, un troyano de acceso remoto (RAT) altamente evasivo diseñado para eludir los mecanismos de detección tradicionales de los EDR mediante el uso directo de llamadas al sistema (*direct syscalls*) y la eliminación completa de su tabla de importaciones (IAT).

## 2. Flujo de Infección y Análisis Técnico

### Fase 1: Engaño y Ejecución Inicial (Pre-install Hook)

* **Paquetes señuelo:** Nombres como `api-nebula` o `llm-nebula` integran un cliente de IA legítimo y funcional para evadir inspecciones superficiales de código.

* **Mecanismo de disparo:** Un script oculto en el ciclo de instalación (`preinstall.cjs`) se ejecuta automáticamente al instalar la dependencia.

* **Ofuscación:** El *dropper* utiliza una máquina virtual basada en `Function`-constructor combinada con cifrado XOR para dificultar el análisis estático y la detección por firmas.

### Fase 2: Evasión en Kernel / User-Mode

* **IAT vacía y sin DLLs:** La build de KNTRAT no importa bibliotecas dinámicas estándar (`DLLs`), dejando la *Import Address Table* (IAT) completamente vacía.

* **Direct Syscalls:** Reimplementa la funcionalidad de la API de Windows invocando directamente llamadas al sistema (*syscalls*). Esto invalida el *API hooking* en modo usuario empleado por múltiples soluciones EDR.

### Fase 3: Capacidades Post-Explotación y Persistencia

* **HVNC (Hidden VNC):** Creación de un escritorio oculto en la sesión del usuario bajo el identificador `winsta0\kntrat` para operar sin ser visto.

* **Ejecución Remota:** Shell remota interactiva canalizada a través de *named pipes*.

* **Recolección de Datos:** Capacidad de captura directa de cámara y micrófono.

* **Persistencia:** Modificación de la clave de registro `Winlogon Shell` para garantizar la ejecución tras cada inicio de sesión.

## 3. Indicadores de Compromiso (IoCs) y Artefactos

| Tipo | Indicador / Artefacto | Contexto | 
| ----- | ----- | ----- | 
| **Paquete npm** | `api-nebula` | Paquete señuelo identificado en la campaña NEBULA | 
| **Paquete npm** | `llm-nebula` | Paquete señuelo identificado en la campaña NEBULA | 
| **Script** | `preinstall.cjs` | Hook de preinstalación con dropper ofuscado | 
| **Ruta de archivo** | `%LOCALAPPDATA%\Microsoft\Conhost\conhost.exe` | Ruta anómala asociada a la ejecución del payload | 
| **Objeto / Escritorio** | `winsta0\kntrat` | Escritorio oculto utilizado por el módulo HVNC | 
| **Registro de Windows** | `Winlogon Shell` | Mecanismo de persistencia empleado por el RAT | 

## 4. Mitigación y Recomendaciones Defensivas

### Acciones Inmediatas (Response & Hunting)

1. **Auditoría de dependencias:** Buscar rastros de los paquetes del clúster NEBULA en los `package.json`, `package-lock.json` y cachés locales de npm.

2. **Threat Hunting en endpoints:** Verificar la existencia y hashes de ejecutables en `%LOCALAPPDATA%\Microsoft\Conhost\conhost.exe` y auditar alteraciones no autorizadas en la clave `Winlogon Shell`.

### Endurecimiento Operativo (Hardening)

1. **Bloquear scripts de ciclo de vida:** Establecer como estándar el uso de la bandera `--ignore-scripts` durante la instalación de dependencias en entornos de desarrollo y CI/CD:

   ```bash
   npm install --ignore-scripts
   ```

2. **Aislamiento de red:** Ejecutar la instalación y evaluación de paquetes nuevos o de baja reputación dentro de entornos *sandbox* sin acceso a la red ni privilegios de usuario.

3. **Revisión de seguridad:** Auditar siempre los hooks de instalación (`preinstall`, `postinstall`) y no limitarse únicamente al código fuente del módulo principal.

## 5. Detección (Wazuh + Sysmon)

Las siguientes reglas personalizadas para **Wazuh** (`local_rules.xml`) permiten detectar artefactos clave de esta campaña aprovechando los eventos de **Sysmon** (Event ID 1 para creación de procesos y Event ID 13 para modificación de registro):

```xml
<group name="windows,sysmon,threat_intel,nebula_kntrat,">

  <!-- Detección de ejecución de conhost.exe desde una ruta anómala en AppData -->
  <rule id="100501" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\AppData\\Local\\Microsoft\\Conhost\\conhost\.exe$</field>
    <description>NEBULA/KNTRAT: Ejecución sospechosa de conhost.exe desde ruta anómala en AppData</description>
    <mitre>
      <id>T1036.005</id>
    </mitre>
  </rule>

  <!-- Detección de persistencia mediante modificación de la clave Winlogon Shell -->
  <rule id="100502" level="13">
    <if_group>sysmon_event_13</if_group>
    <field name="win.eventdata.targetObject" type="pcre2">(?i)\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell$</field>
    <description>NEBULA/KNTRAT: Posible persistencia detectada por modificación en la clave Winlogon Shell</description>
    <mitre>
      <id>T1547.004</id>
    </mitre>
  </rule>

  <!-- Detección de ejecución de script preinstall.cjs mediante Node.js -->
  <rule id="100503" level="8">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)node\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)preinstall\.cjs</field>
    <description>Supply Chain Alert: Ejecución de hook preinstall.cjs detectada vía Node.js</description>
    <mitre>
      <id>T1195.002</id>
    </mitre>
  </rule>

</group>
```

## 6. Referencias

* **Investigación original:** CloudSEK GTI — Campaña NEBULA / KNTRAT (septiembre de 2026).

* *Publicación original adaptada desde LinkedIn.*
