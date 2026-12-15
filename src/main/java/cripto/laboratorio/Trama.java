package cripto.laboratorio;

import java.io.*;
import java.util.*;

/** Protocolo binario de aplicación sobre TCP/TLS. Evita deserializar objetos procedentes de la red. */
public record Trama(String tipo, List<String> campos, byte[] datos) {
    public static final int MAXIMO = 4 * 1024 * 1024;
    /** Construye una orden de control sin adjunto binario. */
    public static Trama de(String tipo, String... campos) {
        return new Trama(tipo, List.of(campos), new byte[0]);
    }
    /** Añade los bytes de un texto, imagen o prueba criptográfica sin convertirlos en caracteres. */
    public Trama conDatos(byte[] bytes) { return new Trama(tipo, campos, bytes); }
    /** Obtiene el campo posicional definido para cada tipo de orden. */
    public String campo(int indice) { return campos.get(indice); }

    /** Escribe longitudes explícitas para distinguir concatenaciones ambiguas en firmas y mensajes. */
    public void escribir(DataOutputStream salida) throws IOException {
        if (campos.size() > 20 || datos.length > MAXIMO + 16) throw new IOException("Trama demasiado grande.");
        salida.writeUTF(tipo);
        salida.writeByte(campos.size());
        for (String campo : campos) salida.writeUTF(campo);
        salida.writeInt(datos.length);
        salida.write(datos);
        salida.flush();
    }

    /** Limita tanto la cabecera como los datos antes de reservar el búfer de una transferencia. */
    public static Trama leer(DataInputStream entrada) throws IOException {
        String tipo = entrada.readUTF();
        int cantidad = entrada.readUnsignedByte();
        if (cantidad > 20 || tipo.length() > 32) throw new IOException("Cabecera inválida.");
        List<String> campos = new ArrayList<>();
        for (int indice = 0; indice < cantidad; indice++) {
            String campo = entrada.readUTF();
            if (campo.length() > 8192) throw new IOException("Campo demasiado largo.");
            campos.add(campo);
        }
        int longitud = entrada.readInt();
        if (longitud < 0 || longitud > MAXIMO + 16) throw new IOException("El máximo por envío es 4 MiB.");
        byte[] datos = new byte[longitud];
        entrada.readFully(datos);
        return new Trama(tipo, List.copyOf(campos), datos);
    }

    /** Serializa en memoria la misma representación que firman y comprueban los clientes. */
    public byte[] codificar() {
        ByteArrayOutputStream memoria = new ByteArrayOutputStream();
        try { escribir(new DataOutputStream(memoria)); }
        catch (IOException error) { throw new IllegalArgumentException(error.getMessage(), error); }
        return memoria.toByteArray();
    }

    /** Convierte material público binario a un campo de texto compacto. */
    public static String base64(byte[] datos) { return Base64.getEncoder().encodeToString(datos); }
    /** Reconstruye firmas, vectores y claves públicas desde su representación en la trama. */
    public static byte[] decodificar(String texto) { return Base64.getDecoder().decode(texto); }
}
