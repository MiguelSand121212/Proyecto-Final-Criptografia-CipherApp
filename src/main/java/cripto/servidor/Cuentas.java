package cripto.servidor;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import static cripto.laboratorio.Trama.*;

/** Cuentas persistentes. El fichero sólo contiene nombre, sal y verificador PBKDF2. */
final class Cuentas {
    private final Map<String,String> cuentas = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    private final Path archivo;
    /** Lee el registro local del volumen de datos al iniciar el servidor. */
    Cuentas(Path carpeta) throws Exception {
        archivo = carpeta.resolve("usuarios.txt");
        if (Files.exists(archivo)) for (String linea : Files.readAllLines(archivo)) {
            String[] partes = linea.split(" ", 2);
            cuentas.put(partes[0], partes[1]);
        }
    }
    /** Devuelve una instantánea del directorio sin exponer verificadores. */
    synchronized List<String> nombres() { return List.copyOf(cuentas.keySet()); }
    /** Valida el registro o compara la contraseña con el verificador en tiempo constante. */
    synchronized String identificar(String nombre, String clave, boolean registrar) throws Exception {
        if (!nombre.matches("[\\p{L}0-9_-]{2,24}") || clave.length() < 8 || clave.length() > 128)
            throw new IllegalArgumentException("Nombre de 2–24 letras, números, guion o guion bajo y contraseña de 8–128 caracteres.");
        String registro = cuentas.get(nombre);
        if (registrar && registro != null) throw new IllegalArgumentException("El nombre ya está registrado.");
        if (registrar && cuentas.size() >= 120) throw new IllegalArgumentException("Directorio lleno.");
        byte[] sal = new byte[16];
        if (registro == null) new SecureRandom().nextBytes(sal);
        else sal = decodificar(registro.split(" ")[0]);
        PBEKeySpec parametros = new PBEKeySpec(clave.toCharArray(), sal, 600000, 256);
        byte[] verificador;
        try { verificador = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(parametros).getEncoded(); }
        finally { parametros.clearPassword(); }
        if (registrar) {
            registro = base64(sal) + " " + base64(verificador);
            Files.writeString(archivo, nombre + " " + registro + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            cuentas.put(nombre, registro);
        } else if (registro == null || !MessageDigest.isEqual(verificador, decodificar(registro.split(" ")[1]))) {
            throw new IllegalArgumentException("Usuario o contraseña incorrectos.");
        }
        return cuentas.keySet().stream().filter(nombre::equalsIgnoreCase).findFirst().orElseThrow();
    }
}
