package cripto.biblioteca;

import cripto.modooperacion.Modo;
import java.io.*;
import java.nio.file.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.nio.charset.StandardCharsets;

/** CIFR v1 guarda píxeles o texto. CIFR v2 añade la huella del contenido y la llave de sesión envuelta cuando usa RSA. */
public record Paquete(Seleccion seleccion, Formato formato, int longitudOriginal,
                      byte[] iv, byte[] criptograma, byte[] etiqueta, Archivo archivo) {
    /** Metadatos de CIFR v2 incluidos en el HMAC. Una llave envuelta identifica RSA híbrido. */
    public record Archivo(byte[] sha256, byte[] llaveEnvuelta) {
        public Archivo {
            if (sha256.length != 32 || llaveEnvuelta.length > 1024)
                throw new IllegalArgumentException("Metadatos de archivo inválidos.");
            sha256 = sha256.clone();
            llaveEnvuelta = llaveEnvuelta.clone();
        }
        @Override public byte[] sha256() { return sha256.clone(); }
        @Override public byte[] llaveEnvuelta() { return llaveEnvuelta.clone(); }
    }

    public Paquete(Seleccion seleccion, Formato formato, int longitudOriginal, byte[] iv, byte[] criptograma, byte[] etiqueta) {
        this(seleccion, formato, longitudOriginal, iv, criptograma, etiqueta, null);
    }

    public boolean esRSA() { return archivo != null && archivo.llaveEnvuelta.length > 0; }
    public String metodo() { return esRSA() ? "RSA-OAEP + " + seleccion : seleccion.toString(); }

    private static final int MAGIA = 0x43494652;
    private static final int VERSION_PIXELES = 1, VERSION_ARCHIVO = 2;
    private static final int MAC_BYTES = 32;

    public Paquete {
        validar(seleccion, formato, longitudOriginal, iv.length, criptograma.length, archivo);
        if (etiqueta.length != MAC_BYTES) throw new IllegalArgumentException("Etiqueta de integridad incompleta.");
    }

    private static void validar(Seleccion s, Formato f, int original, int iv, int cifrado, Archivo archivo) {
        if (archivo == null || !f.esImagen()) f.validarLongitud(original);
        else if (original < 1 || original > Formato.MAX_BYTES) throw new IllegalArgumentException("Tamaño de imagen inválido.");
        if (archivo != null && archivo.llaveEnvuelta.length > 0 &&
                (archivo.llaveEnvuelta.length < 256 || s.algoritmo() != cripto.cifradodescifrado.Algoritmo.AES_256 || s.modo() != Modo.CBC))
            throw new IllegalArgumentException("Parámetros del paquete RSA inválidos.");
        boolean relleno = !s.esFlujo() && s.modo() != Modo.CFB;
        int longitud = relleno ? original + s.bloque() - original % s.bloque() : original;
        if (iv != s.bytesIv() || cifrado != longitud) throw new IllegalArgumentException("Longitudes de paquete incorrectas.");
    }

    private byte[] cabecera() {
        return cabecera(seleccion, formato, longitudOriginal, iv, criptograma.length, archivo);
    }
    private static byte[] cabecera(Seleccion seleccion, Formato formato, int longitudOriginal, byte[] iv, int longitudCifrada, Archivo archivo) {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buf)) {
            out.writeInt(MAGIA);
            out.writeByte(archivo == null ? VERSION_PIXELES : VERSION_ARCHIVO);
            out.writeUTF(seleccion.identificador());
            out.writeUTF(seleccion.modoId());
            out.writeUTF(formato.nombre());
            out.writeInt(formato.ancho());
            out.writeInt(formato.alto());
            out.writeByte(formato.canales());
            out.writeInt(longitudOriginal);
            out.writeByte(iv.length);
            out.write(iv);
            if (archivo != null) {
                out.write(archivo.sha256);
                out.writeShort(archivo.llaveEnvuelta.length);
                out.write(archivo.llaveEnvuelta);
            }
            out.writeInt(longitudCifrada);
        } catch (IOException e) { throw new UncheckedIOException(e); }
        return buf.toByteArray();
    }

    static Paquete crearAutenticado(Seleccion seleccion, Entrada entrada, byte[] iv, byte[] cifrado, byte[] clave, Archivo archivo) {
        int longitud = entrada.contenido().length;
        byte[] contexto = cabecera(seleccion, entrada.formato(), longitud, iv, cifrado.length, archivo);
        byte[] etiqueta = calcularEtiqueta(contexto, cifrado, clave);
        return new Paquete(seleccion, entrada.formato(), longitud, iv, cifrado, etiqueta, archivo);
    }

    byte[] autenticar(byte[] clave) {
        return calcularEtiqueta(cabecera(), criptograma, clave);
    }

    private static byte[] calcularEtiqueta(byte[] contexto, byte[] criptograma, byte[] clave) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(clave, "HmacSHA256"));
            byte[] derivada = mac.doFinal("Cifra/paquete/v1/autenticacion".getBytes(StandardCharsets.US_ASCII));
            mac.init(new SecretKeySpec(derivada, "HmacSHA256"));
            mac.update(contexto);
            byte[] etiqueta = mac.doFinal(criptograma);
            var registro = RegistroProceso.actual();
            if (registro != null) {
                registro.bloque(0);
                registro.paso("byte[] etiqueta = mac.doFinal", "Autenticar el paquete",
                        "HMAC-SHA-256 protege la cabecera y el criptograma.", "Cabecera  " + RegistroProceso.hex(contexto) + "\nCriptograma  " + RegistroProceso.hex(criptograma), RegistroProceso.hex(etiqueta));
            }
            return etiqueta;
        } catch (GeneralSecurityException e) { throw new IllegalStateException("HMAC-SHA-256 no disponible.", e); }
    }

    public void guardar(Path ruta) throws IOException {
        try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(ruta, StandardOpenOption.CREATE_NEW))) {
            out.write(cabecera());
            out.write(criptograma);
            out.write(etiqueta);
        }
    }

    public static Paquete leer(Path ruta) throws IOException {
        long total = Files.size(ruta);
        if (total > Formato.MAX_BYTES + 4096L) throw new IOException("El paquete excede el tamaño máximo.");
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(ruta)))) {
            in.mark(4096);
            if (in.readInt() != MAGIA) throw new IOException("El archivo no es un paquete CIFR.");
            int version = in.readUnsignedByte();
            if (version != VERSION_PIXELES && version != VERSION_ARCHIVO) throw new IOException("Formato o versión de .cifra desconocidos.");
            String metodo = in.readUTF(), modo = in.readUTF();
            Seleccion s = Seleccion.leer(metodo,modo);
            Formato f = new Formato(in.readUTF(), in.readInt(), in.readInt(), in.readUnsignedByte());
            int original = in.readInt();
            byte[] iv = in.readNBytes(in.readUnsignedByte());
            Archivo archivo = null;
            if (version == VERSION_ARCHIVO) {
                byte[] sha256 = in.readNBytes(32);
                int longitudLlave = in.readUnsignedShort();
                if (longitudLlave > 1024) throw new IOException("Llave envuelta demasiado larga.");
                archivo = new Archivo(sha256, in.readNBytes(longitudLlave));
            }
            int longitud = in.readInt();
            validar(s, f, original, iv.length, longitud, archivo);
            byte[] canonica = cabecera(s, f, original, iv, longitud, archivo);
            if (total != canonica.length + (long) longitud + MAC_BYTES)
                throw new IOException("Longitud de archivo incompatible con el paquete.");
            in.reset();
            if (!java.util.Arrays.equals(canonica, in.readNBytes(canonica.length)))
                throw new IOException("La codificación de la cabecera no es válida.");
            byte[] cifrado = in.readNBytes(longitud), etiqueta = in.readNBytes(MAC_BYTES);
            if (cifrado.length != longitud || etiqueta.length != MAC_BYTES || in.read() != -1)
                throw new IOException("El paquete está incompleto o contiene datos adicionales.");
            return new Paquete(s, f, original, iv, cifrado, etiqueta, archivo);
        } catch (EOFException e) { throw new IOException("El paquete está incompleto.", e); }
          catch (IllegalArgumentException e) { throw new IOException("Paquete inválido. " + e.getMessage(), e); }
    }
}
