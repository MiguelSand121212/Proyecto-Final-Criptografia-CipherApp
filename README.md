# Hecha por:
Juarez Loo Perla Ethiel y 
Sandoval Serrano José Miguel

# Cifra

Cifra es un laboratorio de criptografía de escritorio en Java Swing. Cifra y descifra texto UTF-8 e imágenes y dibuja el recorrido de los primeros bloques con los valores de la operación.

## Ejecutar

En Windows, abre `Iniciar.cmd`. Requiere Java 21 o posterior. Si todavía faltan los JAR, el lanzador compila el proyecto con el JDK. Desde una terminal en la carpeta del proyecto también puedes ejecutar `java -jar dist/CipherApp/Cifra.jar`, dejando los dos JAR juntos.

Para recompilar y ejecutar las pruebas desde PowerShell:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Compilar.ps1 -Pruebas
```

## Laboratorio – CipherApp

Abre Docker Desktop en el equipo que alojará el servidor. Desde la carpeta del proyecto, ejecuta estos comandos en PowerShell.

```powershell
docker compose up -d --build
docker compose logs laboratorio
```

Abre `Iniciar.cmd` tres veces. En las dos primeras ventanas usa **Laboratorio → Acceder como usuario** para registrar dos cuentas distintas en `127.0.0.1`, puerto `8743`. Compara la huella de cada ventana con la del servidor. Acordad una conversación y autorizad la observación en ambas ventanas para ensayar modificaciones.

En la tercera ventana usa **Laboratorio → Panel del atacante**. El administrador puede consultar el código de esa instalación con `docker compose exec -T laboratorio cat /datos/codigo-observador`. Una vez que aparezca el chat en el panel, envía una foto nueva y abre **Imágenes** para comparar el envío con la entrega. En **Prácticas** puedes combinar los seis pilares y predecir qué sucede en cada caso. Para detener el servicio y mantener el volumen de cuentas, usa `docker compose down`.

El [manual de CipherApp](documentacion/CipherApp.md) incluye conexión por LAN, arquitectura, algoritmos, diagramas, prácticas y pruebas. Las herramientas del taller pueden usarse sin conexión.

## Proceso paso a paso

Abre **Proceso** en la navegación principal. El ejemplo «HOLA» recorre la misma biblioteca que el taller. Puedes elegir el algoritmo, el modo y el sentido, y usar **Anterior**, **Siguiente**, la barra de recorrido o **Automático**. La línea resaltada y el diagrama muestran el mismo instante de la operación. La [guía de Proceso](documentacion/Proceso.md) incluye los métodos reutilizados y la comprobación de resultados.

## Primera práctica con un archivo y RSA

1. Abre **Taller de cifrado → Abrir imagen…** y selecciona un BMP, PNG, JPG o JPEG. Bajo la imagen aparecen sus dimensiones y el tamaño del archivo en bytes. El taller lee el archivo completo y además obtiene los canales RGB o RGBA para dibujar la vista.
2. Elige **Familia de cifrado → RSA**. Pulsa **Generar par RSA** para crear una pareja de 3072 bits. Con **Guardar pública…** y **Guardar privada…** puedes conservarla en PEM. La privada se guarda en PKCS#8 sin contraseña. Entrégale al remitente tu pública y conserva tú la privada.
3. Pulsa **Cifrar entrada**. El taller genera una llave AES-256 nueva para ese paquete. RSA-OAEP protege la llave de sesión con la pública del destinatario. AES-256-CBC cifra el archivo completo con un IV nuevo. El HMAC autentica la cabecera y el criptograma. Para ilustrar el modo, el taller cifra por separado los píxeles con otra llave AES-256 y otro IV.
4. Pulsa **Guardar resultado…**. Para entregar el cifrado, comparte `mensaje.cifra`. El diagrama exportado incluye fragmentos en claro para la exposición.
5. Para recuperar el archivo en otra ventana, usa **Abrir paquete…**, elige `mensaje.cifra`, pulsa **Abrir privada…** y selecciona la privada del destinatario. En la ventana que generó la pareja puedes pulsar **Descifrar** directamente.
6. Comprueba las dos líneas **SHA-256 original** y **SHA-256 recuperado** y el mensaje **Coinciden**. Pulsa **Guardar resultado…** de nuevo. En la nueva carpeta `resultados/descifrado-…` encontrarás, por ejemplo, `recuperada-foto.jpg` y `verificacion-sha256.txt`. El programa vuelve a leer el archivo escrito para verificar su huella antes de publicar la carpeta.

Si dispones únicamente de la llave pública, puedes usar **Abrir pública…** y cifrar para su propietario. Una llave privada equivocada o un paquete alterado impiden la recuperación.

### Qué se comprueba

El SHA-256 original se calcula sobre todos los bytes de la imagen al cifrar. Se conserva en la cabecera autenticada. Al descifrar se verifica el HMAC, se recuperan los bytes y se compara su SHA-256 completo con el original. Así se conservan el formato, la compresión y los metadatos del archivo, incluso en JPEG. El nombre de salida lleva el prefijo `recuperada-`.

También puedes comprobarlo independientemente en PowerShell. Sustituye ambas rutas por tus archivos:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Fotos\foto.jpg'
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Resultados\recuperada-foto.jpg'
```

### Hill, DES, AES y flujo

1. Elige la familia y la variante. Para Hill elige la dimensión de la matriz. Para DES puedes elegir DES o 3DES. Para AES puedes elegir 128, 192 o 256 bits. Estos cifradores admiten **ECB**, **CBC** y **CFB**. Para ChaCha20 o RC4 elige **Flujo**.
2. Conserva la clave hexadecimal que muestra el taller o introduce la correspondiente. Pulsa **Cifrar entrada**. En **Diagrama de flujo** puedes seguir el recorrido de los primeros bloques. Para texto, elige **Entrada → Texto** y escribe el mensaje.
3. Pulsa **Descifrar**. Para retomar un paquete guardado en otra sesión, ábrelo y pega su misma clave hexadecimal. El taller recupera el modo y el IV del paquete. Los archivos de imagen siguen la misma comprobación SHA-256 que en RSA.
4. En **Comparación**, elige comparar tres modos con una llave o tres familias con el mismo modo. Tanto **Salida cifrada** como **Comparación** muestran los canales RGB/RGBA cifrados en las posiciones de la imagen original. En ECB se pueden reconocer patrones. En CBC y CFB cada vista usa su propio IV, así que los colores pueden variar entre ejecuciones.
5. En **Hash y firma**, elige la entrada del taller o un archivo completo. Puedes calcular SHA-256, comparar una huella o firmar los datos con una privada RSA. La firma se guarda en un archivo separado `.sig` y se verifica con la pública o con un certificado compatible.

**Guardar resultado…** exporta la vista del taller como `vista-cifrada.png`. El paquete `mensaje.cifra` contiene el archivo completo cifrado. Por eso los tamaños en bytes de la vista y del criptograma pueden diferir. Al abrir un paquete de archivo por separado, pulsa **Descifrar** para recuperar la imagen y poder volver a exportar una vista de los píxeles.

El taller admite hasta 48 MiB de archivo y hasta 48 MiB de píxeles decodificados. Para imágenes animadas o multipágina, la vista muestra el primer cuadro y el paquete nuevo conserva el archivo completo. Los paquetes de imagen antiguos (CIFR v1) guardaban los píxeles. Se pueden descifrar y exportar como PNG. La recuperación exacta del archivo de origen y su verificación SHA-256 se aplican a los nuevos paquetes de archivo (CIFR v2).

## Organización del código

| Ruta bajo `src/main/java/cripto/` | Propósito |
| --- | --- |
| `Main.java` | Instancia la biblioteca y abre la ventana Swing. |
| `biblioteca/` | `Entrada` carga archivo y píxeles, `BibliotecaCripto` dirige el cifrado y el descifrado, y `Paquete` lee y escribe los formatos CIFR v1 y v2. |
| `modooperacion/` | ECB, CBC y CFB en clases separadas. |
| `cifradodescifrado/` | Hill, DES, 3DES y las tres variantes de AES transforman bloques. `RSA.java` envuelve y recupera la llave AES con OAEP y MGF1 usando SHA-256. |
| `flujo/` | ChaCha20 y RC4, con XOR en ambos sentidos. |
| `seguridad/` | Huellas, firma RSA con SHA-256 y lectura de claves y certificados del JDK. |
| `panel/` | Ventana, paneles, vistas y diagramas. |
| `laboratorio/` | Sesiones, acuerdos, protocolos, cifrado de mensajes y análisis experimental. |
| `servidor/` | Transporte TLS, cuentas, permisos e intermediario. |

`dist/CipherApp/biblioteca-cripto.jar` contiene los paquetes de cifrado, modos, seguridad, laboratorio y servidor. `dist/CipherApp/Cifra.jar` contiene la interfaz y llama a la biblioteca local desde `Main`. El cliente se compila únicamente con el JDK.

Las pruebas están en `src/test/java/`. `PruebasArchivos` compara los archivos en disco byte por byte, comprueba SHA-256 con los cuatro formatos y verifica el rechazo de llaves y paquetes incorrectos. `PruebasCompatibilidad` lee los paquetes anteriores de `src/test/resources/`.

### Llamar a la biblioteca desde Java

```java
import cripto.biblioteca.BibliotecaCripto;
import cripto.biblioteca.Entrada;
import cripto.biblioteca.Paquete;
import cripto.biblioteca.Seleccion;
import cripto.cifradodescifrado.Algoritmo;
import cripto.modooperacion.Modo;
import java.nio.charset.StandardCharsets;

class Ejemplo {
    public static void main(String[] args) {
        BibliotecaCripto biblioteca = new BibliotecaCripto();
        Seleccion seleccion = Seleccion.bloques(Algoritmo.AES_128, Modo.CBC);
        byte[] clave = biblioteca.generarClave(seleccion);
        Paquete paquete = biblioteca.cifrar(Entrada.texto("Hola, profe de cripto"), seleccion, clave);
        Entrada claro = biblioteca.descifrar(paquete, clave);
        System.out.println(new String(claro.bytes(), StandardCharsets.UTF_8));
    }
}
```

## Detalles para la exposición

- **ECB** cifra cada bloque de forma independiente. Bloques en claro iguales dan el mismo criptograma con la misma clave. **CBC** aplica XOR con el IV o el criptograma anterior antes de cifrar. **CFB** cifra el IV o el criptograma anterior y aplica XOR para cifrar y descifrar. ECB y CBC usan PKCS#7. CFB usa segmentos de un bloque y admite un último segmento parcial. [NIST SP 800-38A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf)
- **Hill** admite matrices de 2 × 2 a 16 × 16 módulo 256. El bloque contiene n bytes y la clave n² bytes por filas. Su determinante debe ser impar. En la biblioteca se elige con `Seleccion.hill(n, modo)`. **3DES** aplica DES en orden cifrar, descifrar, cifrar con tres claves. Las tres versiones de **AES** tienen bloques de 16 bytes y claves de 16, 24 y 32 bytes. [FIPS 46-3](https://csrc.nist.gov/pubs/fips/46-3/final) · [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)
- **ChaCha20** usa una clave de 32 bytes, un nonce de 12 bytes y contador inicial 1 en el taller. En el laboratorio puede elegirse el contador. **RC4** se incluye para la práctica histórica. [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html) · [RFC 6229](https://www.rfc-editor.org/rfc/rfc6229.html)
- El paquete usa **HMAC-SHA-256** para detectar cambios en cabecera y criptograma y comprobar la clave al descifrar. **Hash y firma** ofrece diez huellas, incluidas SHA-2, SHA-3, SHA-1 y MD5. La firma RSA de la aplicación usa SHA-256. Al usar un certificado, se comprueban vigencia, uso de clave y firma del contenido. La validación de una cadena de confianza queda fuera de esa verificación.

Para la exposición, **Hill** permite explicar matrices invertibles y aritmética modular. Su linealidad limita la confidencialidad. **DES** ilustra la estructura Feistel y tiene una clave efectiva de 56 bits. **3DES** encadena tres transformaciones DES y conserva el bloque de 64 bits. **AES** usa bloques de 128 bits y 10, 12 o 14 rondas según la llave. **RSA** resuelve la entrega de la llave de sesión a un destinatario que ya ha compartido su pública. En **Proceso → RSA** se ven la operación OAEP del proveedor Java y las llamadas al motor AES del proyecto. En la parte matemática de RSA, la pública contiene el módulo *n* y el exponente *e*. OAEP codifica la llave de sesión con aleatoriedad en un entero *m* y la operación pública calcula *c = mᵉ mod n*. La operación privada recupera el bloque codificado y el proveedor valida OAEP para extraer la llave. La **firma digital** permite verificar la autoría con la pública del firmante.
