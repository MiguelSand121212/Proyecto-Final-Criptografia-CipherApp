package cripto.laboratorio;

import cripto.seguridad.Integridad;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;
import static java.math.BigInteger.*;

/** DH sobre primos seguros. El exponente se crea y permanece en el cliente. */
public final class DiffieHellman {
    private static final SecureRandom ALEATORIO = new SecureRandom();
    public static final BigInteger PRIMO = new BigInteger("""
            FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
            29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
            EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
            E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
            EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
            C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
            83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
            670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
            E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
            DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
            15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
            """.replaceAll("\\s", ""), 16);
    public final BigInteger primo, generador, publica;
    private final BigInteger privada;

    /** Con p y g vacíos usa MODP 2048 del RFC 3526. Valida también el exponente decimal opcional. */
    public DiffieHellman(String valorP, String valorG, String exponente) {
        primo = valorP.isBlank() ? PRIMO : numero(valorP);
        generador = valorG.isBlank() ? TWO : numero(valorG);
        // Para p = 2q + 1 el orden de g en [2,p−2] sólo puede ser q o 2q.
        if (!primo.equals(PRIMO) && (primo.compareTo(valueOf(7)) < 0 || primo.bitLength() > 2048
                || !primo.isProbablePrime(80) || !primo.shiftRight(1).isProbablePrime(80)))
            throw new IllegalArgumentException("Usa un primo seguro p = 2q + 1, de 7 a 2048 bits como máximo.");
        validarPublica(generador);
        BigInteger candidato;
        if (exponente.isBlank()) {
            do {
                candidato = new BigInteger(Math.min(320, primo.bitLength()), ALEATORIO);
            } while (!enIntervalo(candidato) || !enIntervalo(generador.modPow(candidato, primo)));
        } else candidato = numero(exponente);
        if (!enIntervalo(candidato)) throw new IllegalArgumentException("El exponente debe estar entre 2 y p − 2.");
        privada = candidato;
        publica = generador.modPow(privada, primo);
        validarPublica(publica);
    }
    /** Rechaza entradas desmesuradas antes de hacer aritmética modular. */
    public static BigInteger numero(String texto) {
        if (!texto.matches("[0-9]{1,617}")) throw new IllegalArgumentException("Introduce un entero decimal positivo de hasta 617 cifras.");
        return new BigInteger(texto);
    }
    /** Excluye 0, 1 y −1, que dan secretos triviales. */
    private boolean enIntervalo(BigInteger numero) { return numero.compareTo(TWO) >= 0 && numero.compareTo(primo.subtract(TWO)) <= 0; }
    /** Impide intercambiar un elemento de orden 1 o 2. */
    public void validarPublica(BigInteger valor) {
        if (!enIntervalo(valor)) throw new IllegalArgumentException("g o clave pública inválida. Elige otro valor entre 2 y p − 2.");
    }
    /** Calcula B^a o A^b. Extrae una raíz HKDF con la transcripción completa como contexto. */
    public byte[] establecer(BigInteger remota, byte[] contexto) {
        validarPublica(remota);
        BigInteger secreto = remota.modPow(privada, primo);
        validarPublica(secreto);
        return Integridad.SHA_256.autenticar(Integridad.SHA_256.resumir(contexto), secreto.toByteArray());
    }
    /** HKDF-Expand con HMAC-SHA-256. Las etiquetas separan los usos de la raíz. */
    public static byte[] derivar(byte[] raiz, String uso, int longitud) {
        if (longitud < 1 || longitud > 255 * 32) throw new IllegalArgumentException("Longitud HKDF inválida.");
        byte[] etiqueta = ("CipherApp/v1/" + uso).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] resultado = new byte[longitud], anterior = new byte[0];
        for (int inicio=0, i=1; inicio<longitud; inicio+=32, i++) {
            byte[] datos = Arrays.copyOf(anterior, anterior.length + etiqueta.length + 1);
            System.arraycopy(etiqueta,0,datos,anterior.length,etiqueta.length);
            datos[datos.length-1] = (byte)i;
            anterior = Integridad.SHA_256.autenticar(raiz,datos);
            System.arraycopy(anterior,0,resultado,inicio,Math.min(32,longitud-inicio));
        }
        return resultado;
    }
}
