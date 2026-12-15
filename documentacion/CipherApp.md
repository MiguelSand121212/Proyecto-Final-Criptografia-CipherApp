# Guía del laboratorio CipherApp

## Primera práctica con tres ventanas

1. Abrimos Docker Desktop. En PowerShell, entra en la carpeta del proyecto y ejecuta `docker compose up -d --build`. Si actualizas una instalación anterior, hazlo entre prácticas. Las cuentas se guardan en el volumen de Docker y las conversaciones activas residen en memoria.
2. Ejecuta `docker compose logs laboratorio`. Localiza la **huella TLS SHA-256**. Para consultar el **código del observador** de esta instalación ejecuta `docker compose exec -T laboratorio cat /datos/codigo-observador`. El valor `8743` es el puerto TCP.
3. Abrimos `Iniciar.cmd` tres veces. En dos ventanas entra en **Laboratorio → Acceder como usuario**. En el mismo equipo usa `127.0.0.1` y puerto `8743`. Pulsa **Registrarse** para cada cuenta nueva y pon una contraseña de al menos ocho caracteres. Para cuentas existentes pulsa **Iniciar sesión**. Comprueba que la huella presentada coincide con la consola.
4. En la tercera ventana, entra en **Laboratorio → Panel del atacante** con el mismo servidor y el código del paso 2. La lista de chats se llena al establecer una conversación con observación autorizada.
5. En la ventana de Loo selecciona a Miguel y pulsa **Iniciar conversación**. Activa **Confidencialidad**, elige **Hill → 3 × 3 → CBC** y marca **Autorizar al panel del atacante a observar y alterar este chat**. Deja los campos de DH vacíos para que la aplicación los genere. Pulsa **Iniciar comunicación**.
6. En la ventana de Miguel revisa la propuesta, marca **Autorizo la observación y las alteraciones del simulador** y pulsa **Aceptar acuerdo**. Cuando aparezca la conversación activa, usa **Imagen…** en una de las dos ventanas, elige un PNG o JPEG de hasta 4 MiB y confirma la miniatura.
7. En el observador selecciona **Loo – Miguel → Imágenes**. Verás el mapa de bytes del envío y el de la entrega, asociados al mismo identificador. En la ventana del destinatario verás la foto recuperada. Para repetir en claro, un participante pulsa **Configurar conversación**, desactiva **Confidencialidad**, mantiene la autorización, espera la nueva aceptación y envía otra vez la foto.

### Si llegamos a trabajar desde más de un equipo

En el equipo anfitrión consulta la IPv4 de la LAN con `ipconfig`. Copia `.env.example` a `.env` y establece `CIPHER_IP` en esa dirección. `CIPHER_PUERTO` controla el puerto publicado. Aplica el cambio con `docker compose up -d`. En cada ventana usa la IP privada del anfitrión y el puerto publicado. Si el equipo tiene cortafuegos, la conexión necesita acceso a ese puerto desde la red privada. Para terminar la sesión del servidor conservando las cuentas, ejecuta `docker compose down`.

## Qué hace un usuario

| Acción en la ventana del usuario | Qué puedes comprobar |
| --- | --- |
| **Mi clave pública** | Muestra la clave RSA pública de la sesión y su huella. La clave privada permanece en el cliente. |
| **Configurar conversación** | Propone otra configuración a ese contacto. El receptor revisa sus condiciones y acepta la nueva propuesta. El consentimiento del observador se negocia aparte de los seis pilares. |
| **Enviar** o **Imagen…** | Envía texto UTF-8 o los bytes del archivo. El IV o nonce se genera al dejar el campo vacío. El destinatario verifica las protecciones acordadas antes de mostrar el contenido. |
| Seleccionar un mensaje y abrir **Detalles criptográficos** | En **Evidencia** aparecen el identificador, las comprobaciones y los datos del sobre. **Flujo** muestra el recorrido. **Cifrado y bloques** muestra los primeros pasos cuando hubo cifrado y hay un resultado válido. |
| **Guardar original** y **Exportar .cifra para el taller** | Guarda el original de un mensaje válido. Para un mensaje cifrado válido también puedes crear un paquete del taller con su propia clave de exportación. Conserva esa clave para abrirlo después. |
| **Diffie-Hellman** | Muestra el intercambio y los parámetros públicos. Para un ejemplo numérico, usa en una práctica nueva el primo 23, el generador 5 y el exponente 6 en origen. El receptor introduce 15. Los valores públicos son 8 y 19 y el secreto matemático compartido es 2. |
| Seleccionar un mensaje y pulsar **Comparar** | Compara modos, familias, variantes, bloques frente a flujo o huellas sobre la misma entrada recuperada. El taller también permite comparar con su imagen de muestra sin conectar un servidor. |

### Hill con matriz elegible

En **Taller de cifrado → Familia de cifrado → Hill**, usa **Variante** para elegir cualquier tamaño entero desde **2 × 2 hasta 16 × 16**. En una conversación aparece el mismo selector al activar **Confidencialidad**. Un bloque contiene `n` bytes y la clave contiene `n²` bytes ordenados por filas. En CBC y CFB el IV ocupa `n` bytes.

Puedes usar una matriz generada por la aplicación. Si prefieres introducir una, cada byte se escribe con dos dígitos hexadecimales y el determinante debe ser impar para permitir el descifrado módulo 256. Por ejemplo, para 3 × 3, `000100010100020301` representa las filas `0 1 0`, `1 1 0` y `2 3 1`. Transforma el bloque `01 02 03` en `02 03 0b` al aplicar Hill directamente. En un chat, si eliges matriz manual, ambos usuarios introducen la misma. El taller recuerda la dimensión en el paquete y abre los paquetes Hill 2 × 2 de la versión anterior.

## Qué hace el observador

| Pestaña | Uso |
| --- | --- |
| **Tránsito** | Compara los informes del envío y la entrega. El selector conserva las prácticas del intermediario. **Resultados y evidencia** recoge la bitácora y, cuando lo hay, el veredicto del receptor. Un evento pendiente aún espera el envío de un usuario. |
| **Imágenes** | Muestra la última imagen observada en el chat seleccionado. Con confidencialidad, cada color procede de tres bytes del archivo cifrado. En archivos grandes se toma una muestra distribuida por todo el archivo. En claro se abre una miniatura de la foto. Una entrega pendiente o descartada tiene su propio indicador. |
| **Prácticas** | Copia inicialmente los pilares del chat. Puedes cambiar cualquier combinación, usar **Sin pilares**, **Todos** o **Copiar acuerdo del chat**, y alternar HMAC si activas integridad. El indicador cuenta los casos expuestos entre los seis ejemplos. Elige un caso, predice **Sí** o **No** y lee el efecto. Los cambios de esta pestaña son locales al ejercicio. |
| **Diagnóstico** | Resume las propiedades del acuerdo vigente y las limitaciones del algoritmo o modo. |
| **Acuerdo y DH** | Muestra participantes, permisos, protecciones negociadas y valores públicos del intercambio. |

El chat cifra el archivo completo, incluidos los datos de compresión de un JPEG o PNG. Por eso el mapa de una foto cifrada puede parecer ruido incluso en ECB. Para estudiar los contornos que deja ECB al cifrar bloques de píxeles crudos, abre la misma foto en **Taller de cifrado → Comparación**.

Así se ve la misma imagen cifrada al salir del emisor y al llegar al destinatario en una sesión de prueba con Hill 7 × 7 y CBC.

![Mapa RGB de una imagen cifrada en el envío y en la entrega](imagenes/imagen-observada.png)

### Ejercicios

En **Prácticas**, pulsamos **Sin pilares**, selecciona un caso y responde la pregunta. Activa después la protección indicada y repite. También puedes empezar desde **Copiar acuerdo del chat** para comparar tu predicción con la configuración que está usando la pareja.

| Caso | Cambio que puedes ensayar | Qué explica el resultado |
| --- | --- | --- |
| Observación de una imagen | Activa confidencialidad. | La foto legible pasa a representarse mediante bytes cifrados. En un chat, los dos participantes conservan la capacidad de descifrarla. |
| Cambio de un mensaje | Compara integridad con hash simple, con HMAC y con firma por mensaje. | El ejemplo compara dos totales distintos. Un hash público actualizado puede coincidir con la copia. El HMAC o la firma verifican también el contenido. |
| Pérdida de una entrega | Activa disponibilidad. | Si el receptor vuelve a tiempo, la cola reintenta el mismo identificador y espera acuse. La recuperación depende del plazo y del número de reintentos. |
| Cambio de identidad en DH | Activa autenticación. | La firma vincula los valores públicos con la identidad de sesión. Cambiar el valor invalida esa firma. |
| Disputa sobre autoría | Activa no repudio. | Un tercero puede verificar la firma del mensaje con la clave pública. Vincular esa clave con una persona sigue dependiendo de su identificación y custodia. |
| Lectura por un tercero | Alterna control de acceso y confidencialidad por separado. | El control de acceso decide quién puede obtener el archivo. La confidencialidad protege los bytes de quien carece de la clave. |

![Selección de los seis pilares y respuesta explicada en Prácticas](imagenes/practicas.png)

En **Tránsito**, las prácticas de observación, comparación, DH y autoría tienen resultados locales. Las pruebas de entrega registran estados en la bitácora y las verificaciones del destinatario aparecen cuando éste procesa el mensaje. Para tu exposición, distingue entre el **resultado del ejemplo** en Prácticas y la **evidencia de esa entrega** en Tránsito.

## Recorrido de una imagen cifrada

```mermaid
sequenceDiagram
    participant A as Usuario emisor
    participant S as Servidor
    participant B as Usuario receptor
    participant O as Observador autorizado
    A->>S: Propuesta con pilares y valor público A
    S->>B: Revisar y aceptar propuesta
    B-->>A: Valor público B y confirmación vía servidor
    A-->>B: Confirmación del acuerdo vía servidor
    A->>S: Archivo cifrado y pruebas acordadas
    S-->>O: Copia del envío
    S->>B: Entrega
    S-->>O: Copia de la entrega
    B->>B: Verificar y recuperar imagen
    B-->>S: Resultado de la verificación
    S-->>O: Evento del receptor
```

La biblioteca local implementa ECB, CBC y CFB. Los clientes acuerdan el secreto mediante Diffie-Hellman y derivan claves con HKDF y HMAC-SHA-256. El algoritmo elegido protege el contenido en la capa de aplicación. TLS protege cada enlace con el servidor. Para seguir el código, comienza por `PanelUsuario.java` y `PanelAtacante.java` en `src/main/java/cripto/panel`. `Sesion.java` y `Mensaje.java` construyen y verifican los sobres, y `Servidor.java` gestiona entrega, permisos y consentimiento.

## Si algo no aparece

- **Código de observador incorrecto.** Consulta el código en el mismo servidor al que conectaste las tres ventanas y pégalo en **Código de observación del servidor**.
- **Lista de chats vacía.** Comprueba que los dos usuarios estén conectados y que ambos hayan aceptado la observación en el acuerdo vigente.
- **Pestaña Imágenes vacía.** Selecciona la pareja correcta y envía una foto nueva con el observador conectado. Un mensaje de texto no produce una miniatura.
- **Una ventana ofrece únicamente Hill 2 × 2.** Abre `Iniciar.cmd` desde esta carpeta para cargar el cliente actualizado. En el anfitrión actualiza también el servicio Docker antes de negociar dimensiones nuevas.
- **Comprobar la instalación.** Ejecuta `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Compilar.ps1 -Pruebas`. Se prueban paquetes, matrices, cifrado y descifrado, negociación por TLS, imágenes, prácticas, ventanas Swing y perfiles de los seis pilares con un servidor temporal.
