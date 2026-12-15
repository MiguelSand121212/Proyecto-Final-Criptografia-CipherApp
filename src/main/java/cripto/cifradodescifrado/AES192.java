package cripto.cifradodescifrado;

/** AES-192 prepara una llave de 24 bytes para el motor de bloques compartido. */
public final class AES192 extends MotorAES {
    public AES192(byte[] clave) {
        super(Algoritmo.AES_192, clave);
    }
}
