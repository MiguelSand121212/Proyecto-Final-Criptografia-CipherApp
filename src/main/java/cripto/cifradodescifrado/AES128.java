package cripto.cifradodescifrado;

/** AES-128 prepara una llave de 16 bytes para el motor de bloques compartido. */
public final class AES128 extends MotorAES {
    public AES128(byte[] clave) {
        super(Algoritmo.AES_128, clave);
    }
}
