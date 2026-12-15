package cripto.cifradodescifrado;

import cripto.biblioteca.RegistroProceso;
import java.security.*;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** RSA transporta la llave AES de un único paquete. OAEP y su máscara usan SHA-256. */
public final class RSA {
    private RSA() {}

    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    public static byte[] envolver(byte[] sesion, PublicKey publica) throws GeneralSecurityException {
        return transformar(Cipher.ENCRYPT_MODE, publica, sesion);
    }

    public static byte[] recuperar(byte[] envuelta, PrivateKey privada) throws GeneralSecurityException {
        try {
            return transformar(Cipher.DECRYPT_MODE, privada, envuelta);
        } catch (javax.crypto.BadPaddingException | javax.crypto.IllegalBlockSizeException e) {
            throw new InvalidKeyException("La llave privada no corresponde al paquete o la llave envuelta fue alterada.", e);
        }
    }

    private static byte[] transformar(int sentido, Key llave, byte[] datos) throws GeneralSecurityException {
        if (!(llave instanceof RSAKey rsa) || rsa.getModulus().bitLength() < 2048 || rsa.getModulus().bitLength() > 8192)
            throw new InvalidKeyException("Selecciona una llave RSA de 2048 a 8192 bits.");
        Cipher motor = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        var registro = RegistroProceso.actual();
        boolean envolver = sentido == Cipher.ENCRYPT_MODE;
        if (registro != null) registro.paso("Cipher motor = Cipher.getInstance", "Seleccionar RSA-OAEP",
                "Java prepara el cifrador asimétrico para transportar la llave de sesión.", "RSA", motor.getAlgorithm());
        motor.init(sentido, llave, OAEP);
        if (registro != null) registro.paso("motor.init", "Preparar OAEP",
                "OAEP y MGF1 usan SHA-256.", envolver ? "Llave pública" : "Llave privada",
                rsa.getModulus().bitLength() + " bits");
        byte[] resultado = motor.doFinal(datos);
        if (registro != null) registro.paso("byte[] resultado = motor.doFinal", envolver ? "Envolver llave AES" : "Recuperar llave AES",
                "El proveedor ejecuta RSA-OAEP sobre la llave de sesión del ejemplo.", RegistroProceso.hex(datos), RegistroProceso.hex(resultado));
        return resultado;
    }
}
