# Proceso

Abrimos `Iniciar.cmd` y seleccionamos **Proceso** en la barra principal. El ejemplo inicial cifra **HOLA** con Hill 2 × 2 en ECB. UTF-8 produce los bytes hexadecimales `48 4f 4c 41`. Para esta variante se usa la matriz de ejemplo con filas `3, 3` y `2, 5`. En el primer bloque, la fila superior calcula `3 × 72 + 3 × 79 = 453`. Al conservar los ocho bits bajos sale `c5`. La siguiente fila produce `1b`. Puedes seguir ambas operaciones en el código.

## Para una demostración

1. Pulsamos **Siguiente** para seguir el ejemplo. El encabezado izquierdo identifica el archivo, el método y las líneas reales. Las flechas de la derecha conectan el paso anterior, el activo y el siguiente. El nodo activo muestra sus operandos y su resultado.
2. Elegimos **AES → AES-128 → CBC → Cifrar**. En **XOR con el registro CBC** verás cómo entra el IV. Durante **ShiftRows** podrás comparar el estado de entrada y el de salida como matrices de 4 × 4. Cada columna contiene cuatro bytes consecutivos. Al volver a **Cifrar bloque CBC** verás qué bloque recibió el motor y qué criptograma devolvió.
3. Usamos **Anterior** para repetir la explicación o arrastra la barra para saltar de ronda. **Automático** avanza cada 1,5 segundos. Se detiene al pulsar **Pausar**, navegar manualmente, cambiar la configuración, salir de Proceso o alcanzar el último paso.
4. Cambiamos a **Descifrar**. Se usa el paquete creado para esa selección, con su misma clave y su IV o nonce. En **Parámetros del ejemplo** puedes consultar la clave, el vector cuando corresponda y el criptograma. El resultado final del descifrado es `48 4f 4c 41`.
5. Para contrastar los modos elige **CFB → Descifrar**. Observa que el registro pasa por la primitiva de **cifrado**. El XOR posterior recupera el texto.

![Recorrido de ShiftRows en el código de MotorAES, con sus estados antes y después](imagenes/proceso.png)

## Qué se está ejecutando

Los botones del taller llaman a `PanelTaller.cifrar` y `PanelTaller.descifrar`. Proceso entra por los mismos métodos de `BibliotecaCripto`. `Seleccion.aplicar` elige un motor de bloques y su modo, o un cifrador de flujo. El paquete del taller genera y verifica su HMAC en ese mismo recorrido.

| Selección | Implementación que se recorre |
| --- | --- |
| Hill, de 2 × 2 a 16 × 16 | `Hill.invertir`, `cifraBloque`, `descifraBloque` y `multiplicar`. Trabaja sobre vectores columna de bytes módulo 256. El panel presenta la suma con signo que calcula Java antes de convertirla a byte. |
| DES | `DES.cifraBloque` y `descifraBloque` llaman a `transformar`. Se observan la preparación de subclaves, las permutaciones y las 16 rondas con `feistel`. Las tablas de esta implementación combinan las cajas S con la permutación P. |
| 3DES | `TripleDES.cifraBloque` y `descifraBloque` encadenan tres llamadas al mismo `DES.transformar`. El indicador muestra la etapa y la ronda. |
| AES-128, AES-192 y AES-256 | `AES128`, `AES192` y `AES256` heredan `MotorAES.cifraBloque` y `MotorAES.descifraBloque`. El motor usa `expandir`, `sumarClave`, `sustituir`, `desplazarFilas` y `mezclarColumnas` para las 10, 12 o 14 rondas correspondientes. |
| RSA híbrido | `BibliotecaCripto.cifrarRSA` y `descifrarRSA` llaman a `RSA.transformar`. Se recorre la configuración de OAEP y la entrada y salida de `Cipher.doFinal` al envolver o recuperar la llave del ejemplo. El cifrado de contenido continúa en el motor local AES-256-CBC. |
| ChaCha20 | `Flujo.procesar` selecciona `ChaCha20.procesar`. Se muestran el contador inicial del taller, el nonce, los cuartos de ronda de `cuartoDeRonda`, la suma de palabras y el XOR. |
| RC4 | `Flujo.procesar` selecciona `RC4Clasico.procesar`. KSA prepara la permutación y PRGA obtiene los octetos que intervienen en el XOR. |
| ECB, CBC y CFB | `Modo.procesar` selecciona `ECB.procesar`, `CBC.procesar` o `CFB.procesar`. ECB y CBC incluyen el relleno PKCS#7 o su retirada. CFB conserva la longitud del segmento final. |

## Del botón al resultado con AES-128 y CBC

1. `PanelTaller.seleccion` lee la variante y el modo de los selectores. `leerClave` convierte los dígitos hexadecimales en los 16 bytes de la llave. Para texto, `Entrada.texto` usa UTF-8.
2. `BibliotecaCripto.cifrar` valida la llave y genera el IV. `Seleccion.aplicar` crea el motor AES-128 con esa llave y llama a `Modo.procesar`.
3. `Modo` aplica PKCS#7 una vez. `CBC.cifrarBloques` combina el primer bloque con el IV mediante XOR y llama a `cifraBloque`. Usa el criptograma que acaba de obtener como registro para el bloque siguiente.
4. `Paquete.crearAutenticado` devuelve los datos cifrados, el IV, los metadatos y la etiqueta HMAC. `BibliotecaCripto.descifrar` comprueba esa etiqueta con la llave recibida y recupera del paquete la selección y el IV.
5. `CBC.descifrarBloques` llama a `descifraBloque` y luego aplica XOR con el registro. `Modo` valida y retira el relleno. El taller recibe una `Entrada` con el formato y los bytes originales.

Con un mensaje de 32 bytes, AES-128 en CBC devuelve 48 bytes de criptograma. Los 16 adicionales forman un bloque completo de relleno. En CFB el mismo mensaje produce 32 bytes. Para reproducir esta comparación, las pruebas usan dos bloques completos y dos bloques más un byte por selección. Los 124 paquetes anteriores están guardados en `src/test/resources/compatibilidad/cifra-v1.tsv`, junto con las huellas completas de los diez algoritmos.

## Archivos de esta integración

Las rutas Java de esta tabla parten de `src/main/java/cripto/`.

| Archivos | Cambio |
| --- | --- |
| `panel/Ventana.java` | Entrada en la navegación principal y pausa al cambiar de apartado. |
| `panel/PanelProceso.java`, `EjemploProceso.java` | Selector, ejemplo, caché por configuración, índice de lectura y temporizador. |
| `panel/FuenteProceso.java`, `DiagramaProceso.java`, `ValorProceso.java` | Fuente de cada método, selección de sus líneas, nodos y visualización de los valores capturados. |
| `biblioteca/RegistroProceso.java` | Captura opcional por hilo. Cada paso guarda textos inmutables con sus valores, el sitio de ejecución, el bloque, la ronda y la etapa. |
| `biblioteca/Entrada.java`, `BibliotecaCripto.java`, `Seleccion.java`, `Paquete.java` | Puntos de observación en el recorrido habitual del taller. |
| `modooperacion/Modo.java`, `ECB.java`, `CBC.java`, `CFB.java` | Captura del relleno y de las operaciones reales sobre bloques y registros. |
| `cifradodescifrado/Hill.java`, `DES.java`, `TripleDES.java`, `MotorAES.java` | Captura de matrices, subclaves, etapas y estados de las rondas. |
| `flujo/ChaCha20.java`, `RC4Clasico.java` | Captura de estados y bytes en los dos cifradores de flujo. |
| `Compilar.ps1`, en la raíz | Incluye las fuentes Java de la compilación en `biblioteca-cripto.jar` y ejecuta las pruebas del apartado. |
| `src/test/java/cripto/panel/PruebasProceso.java` | Comprueba los dos sentidos, valores internos conocidos, fuentes empaquetadas, navegación y reproducción automática. |
| `README.md`, `documentacion/Proceso.md`, `documentacion/imagenes/proceso.png` | Acceso a esta guía y captura de la interfaz. |

Para repetir las pruebas desde la carpeta del proyecto, ejecutamos en PowerShell:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Compilar.ps1 -Pruebas
```

Para usar la aplicación empaquetada, conservamos juntos `Cifra.jar` y `biblioteca-cripto.jar` de `dist/CipherApp`. El código mostrado viaja en los JAR y la demostración funciona sin servidor.
